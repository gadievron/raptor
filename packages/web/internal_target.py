"""The internal address that a web scan may reach: the target that the user named.

A scan refuses addresses of this computer and of internal networks, so that a
scanned site cannot lead it there. Only the host and port of ``--url`` may be
internal. The name is looked up once, before the scan, and every connection of
the run goes to the addresses found then. A name that leads to the internet at
that moment gets no such permission later.

An agent may name any address, so it gets no internal target: the user starts
such a scan in a terminal of their own (:func:`started_by_the_user`).
"""
from __future__ import annotations

import ipaddress
import os
import re
import shlex
import socket
import sys
from collections.abc import Collection
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from packages.web.client import _canonical_pin_host, _non_global_answer
from packages.web.origin import origin_of

_INTERNAL = tuple(map(ipaddress.ip_network, (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "::1/128",
    "fc00::/7")))
_LINK_LOCAL = tuple(map(ipaddress.ip_network, ("169.254.0.0/16", "fe80::/10")))
# Services that hand out the credentials of a cloud machine or container.
_METADATA = tuple(map(ipaddress.ip_network, (
    "169.254.169.0/24", "169.254.170.0/24", "169.254.42.42/32", "169.254.0.23/32", "100.100.100.200/32", "192.0.0.192/32",
    "168.63.129.16/32", "fd00:ec2::/32", "fd20:ce::254/128", "fd00:42::42/128")))
_METADATA_NAMES = frozenset((
    "metadata", "metadata.google.internal", "metadata.goog", "metadata.azure.internal", "instance-data",
    "instance-data.ec2.internal", "metadata.tencentyun.com", "metadata.platformequinix.com"))


#: Internal targets that whoever runs a job allows, as exact host:port pairs.
JOB_SETTING = "RAPTOR_WEB_INTERNAL_TARGETS"


@dataclass(frozen=True)
class InternalTarget:
    host: str
    port: int
    #: What ``WebClient._pinned_dns`` takes; None for an address without a name.
    pinned: tuple[str, int, tuple[Any, ...]] | None

    @property
    def addresses(self) -> str:
        found = [row[4][0] for row in self.pinned[2]] if self.pinned else [self.host]
        return ", ".join(dict.fromkeys(found))

    @property
    def for_the_job(self) -> str:
        """The value of the setting that allows this target."""
        return f"[{self.host}]:{self.port}" if ":" in self.host else f"{self.host}:{self.port}"

    def covers(self, url: str) -> bool:
        """Host and port must both be the ones of ``--url``."""
        _scheme, host, port = origin_of(url)
        return (host, port) == (self.host, self.port)


def _in(address: Any, networks: tuple[Any, ...]) -> bool:
    return any(address.version == network.version and address in network for network in networks)


def _is_metadata(address: Any) -> bool:
    """Also for the IPv4 address in the last part of an IPv6 one.

    Providers and address translators write them so, for example
    ``fe80::a9fe:a9fe``, with any prefix.
    """
    if address.version == 6 and _in(ipaddress.IPv4Address(int(address) & 0xFFFFFFFF), _METADATA):
        return True
    return _in(address, _METADATA)


def _is_internal(address: Any, *, by_name: bool) -> bool:
    """False for an ordinary address of the internet; raises ValueError for one that stays refused."""
    text = str(address)
    address = getattr(address, "ipv4_mapped", None) or address
    if _is_metadata(address):
        raise ValueError(f"{text} belongs to the metadata service of a cloud provider, which is never scanned")
    if _in(address, _INTERNAL):
        return True
    if _in(address, _LINK_LOCAL):
        if by_name:
            raise ValueError(f"the name leads to {text}; give such a link-local address itself in --url")
        return True
    if _non_global_answer(address) is not None:
        raise ValueError(f"{text} is neither an address of an internal network nor one of the internet")
    return False


def internal_target(url: str) -> InternalTarget | None:
    """The internal target that *url* names, or None if it is not one.

    Raises ValueError, with a text for the user, if the address is never scanned.
    """
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("--url must be an http or https address")
    _scheme, host, port = origin_of(url)
    if port < 0:
        raise ValueError("--url has an invalid port")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return InternalTarget(host, port, None) if _is_internal(address, by_name=False) else None
    name = _canonical_pin_host(host)
    if not name:
        raise ValueError(f"{host!r} is not a valid host name")
    if name in _METADATA_NAMES:
        raise ValueError(f"{name} is the metadata service of a cloud provider, which is never scanned")
    try:
        found = tuple(socket.getaddrinfo(name, port, proto=socket.IPPROTO_TCP))
    except OSError:
        return None  # Perhaps a proxy knows it. The client decides on each request.
    # Judge every address. A name that also leads to the internet is no
    # internal target, and the client refuses its internal address.
    internal = [_is_internal(ipaddress.ip_address(row[4][0]), by_name=True) for row in found]
    return InternalTarget(host, port, (name, port, found)) if internal and all(internal) else None


def _allowed_target(entry: str, scheme: str) -> tuple[str, int]:
    """Host and port of one entry; raises ValueError for anything but an exact target."""
    if entry.lower() == "all" or entry.endswith(":") or re.search(r"[^\w.:\[\]-]", entry):
        raise ValueError("not a host")
    _scheme, host, port = origin_of(f"{scheme}://{entry}")
    if port < 1:
        raise ValueError("no such port")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        # A last part of digits only belongs to an address, or to a range of them.
        if not _canonical_pin_host(host) or host.rstrip(".").rpartition(".")[2].isdigit():
            raise ValueError("not a host") from None
        metadata = _canonical_pin_host(host) in _METADATA_NAMES
    else:
        metadata = _is_metadata(address)
    if metadata:
        raise ValueError("metadata")
    return host, port


def targets_of_the_job(url: str, *, agent: bool) -> frozenset[tuple[str, int]]:
    """The targets in RAPTOR_WEB_INTERNAL_TARGETS; raises ValueError for a wrong entry.

    In an agent session the variable counts only if the session was started
    with it. It is taken out of the environment, so that no tool inherits it.
    """
    from core.security.session_variables import SetBy, set_by
    if not os.environ.get(JOB_SETTING):
        return frozenset()
    counts = not agent or set_by(JOB_SETTING) is SetBy.FRONT_END
    value = os.environ.pop(JOB_SETTING)
    if not counts:
        print(f"raptor web: {JOB_SETTING} is ignored. In an agent session it counts only if the session was "
              "started with it.", file=sys.stderr)
        return frozenset()
    allowed = set()
    for entry in map(str.strip, value.split(",")):
        try:
            allowed.add(_allowed_target(entry, urlsplit(url).scheme))
        except ValueError as error:
            raise ValueError(
                f"{JOB_SETTING} names {entry!r}, the metadata service of a cloud provider, which is never scanned"
                if str(error) == "metadata" else
                f"{JOB_SETTING} has the entry {entry!r}. Each entry is one host or address, with a port if it is "
                "not the normal one, for example staging.corp:8443,10.0.0.5:8080. Web addresses, wildcards and "
                "address ranges are not accepted") from error
    return frozenset(allowed)


def is_internal_host(name: str) -> bool:
    """Whether *name* leads to an address that is not one of the internet."""
    try:
        return any(_is_internal(ipaddress.ip_address(row[4][0]), by_name=True)
                   for row in socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP))
    except OSError:
        return False  # Unknown here. The connection to it is judged again.
    except ValueError:
        return True


def started_by_the_user() -> bool:
    """Whether the user started this command in a terminal; uncertainty says no.

    A program that detaches itself and brings its own terminal can look like
    the user. The front end's permission for the command stands before that.
    """
    from core.annotations import provenance
    from core.security.operator_folders import in_agent_session
    if in_agent_session():
        return False
    context = provenance.detect_invocation_context()
    parents = context[provenance.PARENTS_KEY].split(",")
    return (context[provenance.PROVENANCE_KEY] == provenance.INTERACTIVE_TTY
            and context[provenance.SID_KEY] == provenance.SID_INHERITED
            and not any(name == "script" or provenance._VERSION_COMM.fullmatch(name) for name in parents)
            # Only Linux tells the parents here; elsewhere in_agent_session has asked ps.
            and (parents != ["unknown"] or sys.platform != "linux"))


def command_for_the_user(arguments: list[str], options: Collection[str]) -> str:
    """The same scan as a command for bash or zsh in another terminal, without its secrets.

    *options* are the names of all options, because a shortened one counts too.
    """
    from core.security.redaction import redact_secrets
    shown, hide = [], False
    for argument in arguments:
        option, given, _value = argument.partition("=")
        meant = [option, *(name for name in options if name.startswith(option))] if option.startswith("--") else []
        secret = any(re.search(r"passw|token|cookie|header|secret|data", name) for name in meant)
        shown.append(f"{option}=YOUR_VALUE" if secret and given
                     else "YOUR_VALUE" if hide else redact_secrets(argument))
        hide = bool(secret) and not given
    root = Path(__file__).resolve().parents[2]
    return f"cd {shlex.quote(os.getcwd())} && {shlex.join([str(root / 'bin' / 'raptor'), 'web', *shown])}"
