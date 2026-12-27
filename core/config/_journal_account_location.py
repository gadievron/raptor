"""Bounded local Linux account metadata for the fixed journal config store.

This proposed backend reads only the installed system account file. It does
not invoke NSS, directory services, a subprocess or an environment fallback.
It is a trusted-root/system-file model, not account issuer attestation.
No live use is admitted by the presence of this source draft.
"""

from __future__ import annotations

import os
import stat
import sys
from dataclasses import dataclass

from core.security.file_policy import validate_file_permissions
from core.security._retirement_exception import exception_state


class AccountLocationRefused(RuntimeError):
    """The supported bounded local account identity is unavailable."""


@dataclass(frozen=True)
class AccountLocation:
    uid: int
    gid: int
    home: str


def _parse_local_account(data: bytes, *, uid: int, gid: int) -> AccountLocation:
    """Parse bounded system-file bytes; this helper does not prove origin."""
    if type(data) is not bytes or not 1 <= len(data) <= 1048576:
        raise AccountLocationRefused("bounded local account file required")
    if type(uid) is not int or uid < 0 or type(gid) is not int or gid < 0:
        raise AccountLocationRefused("kernel account identity required")
    if any((value < 32 and value != 10) or value == 127 for value in data):
        raise AccountLocationRefused("LF-delimited local account text required")
    lines = data.split(b"\n")
    if lines[-1] == b"":
        lines.pop()
    if len(lines) > 4096:
        raise AccountLocationRefused("local account record bound exceeded")
    matches = []
    for line in lines:
        if len(line) > 16384 or b"\x00" in line:
            raise AccountLocationRefused("invalid local account record")
        if not line or line.startswith(b"#"):
            continue
        fields = line.split(b":")
        if len(fields) != 7:
            raise AccountLocationRefused("unsupported local account record")
        if not fields[0] or fields[0].startswith((b"+", b"-")):
            raise AccountLocationRefused("local account name required; compat directives unsupported")
        numeric_uid, numeric_gid = fields[2:4]
        if (not numeric_uid or not numeric_uid.isdigit() or len(numeric_uid) > 10
                or not numeric_gid or not numeric_gid.isdigit() or len(numeric_gid) > 10):
            # Includes NSS compat +/- directives; do not silently consult NSS.
            raise AccountLocationRefused("local numeric identity required")
        if int(numeric_uid) != uid:
            continue
        try:
            home = fields[5].decode("utf-8", errors="strict")
        except UnicodeError as error:
            raise AccountLocationRefused("local account home encoding refused") from error
        if (not home.startswith("/") or home == "/" or "\x00" in home
                or any(part in {"", ".", ".."} for part in home.split("/")[1:])):
            raise AccountLocationRefused("normalised absolute account home required")
        # Account-file primary GID is not process authority. The installed
        # selector checks real/effective kernel GID equality separately and
        # retains that actual GID, preserving legitimate changed-group use.
        matches.append(AccountLocation(uid, gid, home))
    if len(matches) != 1:
        raise AccountLocationRefused("unique local account identity required")
    return matches[0]


def _identity(info):
    return info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode)


def _stamp(info):
    return (_identity(info), info.st_uid, info.st_gid, info.st_mode,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def select_local_account_location(*, budget_type: type[Exception]) -> AccountLocation:
    """Read fixed root-owned local Linux metadata; never run general NSS.

    This is synchronous bounded byte/record work, NOT a wall-time guarantee:
    a hung/malicious filesystem can block OS operations. Admission therefore
    still requires a trusted local system-filesystem resource profile. The
    caller must complete all returned source/owner checks before key access.
    """
    if sys.platform != "linux":
        raise AccountLocationRefused("local Linux account backend required")
    if not isinstance(budget_type, type) or not issubclass(budget_type, Exception):
        raise AccountLocationRefused("original parent terminal type required")
    uid, gid = os.getuid(), os.getgid()
    if uid != os.geteuid() or gid != os.getegid():
        raise AccountLocationRefused("equal real and effective identity required")
    records = []
    links = []
    result: AccountLocation
    primary = None
    faults = []

    def opened(name, flags, parent=None):
        # Unpublished positive FD has no external consumer until return.
        # This synchronous private path assumes no external close/reuse;
        # metadata failure is not permission to guess-close a later number.
        record = {"fd": None, "identity": None, "attempted": False}
        records.append(record)
        try:
            fd = os.open(name, flags, dir_fd=parent)
        except BaseException:
            record["attempted"] = True  # No positive native resource.
            raise
        record["fd"] = fd
        try:
            record["identity"] = _identity(os.fstat(fd))
        except BaseException:
            record["attempted"] = True
            try:
                os.close(fd)
            except BaseException as close_error:
                faults.append(close_error)
            raise
        return fd

    def system_directory(fd):
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode):
            raise AccountLocationRefused("system directory required")
        validate_file_permissions(info, owner_uid=0, forbidden_mode_bits=0o6022)

    try:
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        root_fd = opened("/", flags)
        system_directory(root_fd)
        etc_fd = opened("etc", flags, root_fd)
        system_directory(etc_fd)
        links.append((root_fd, "etc", etc_fd))
        account_fd = opened(
            "passwd", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, etc_fd,
        )
        links.append((etc_fd, "passwd", account_fd))
        before = os.fstat(account_fd)
        if not stat.S_ISREG(before.st_mode) or not 1 <= before.st_size <= 1048576:
            raise AccountLocationRefused("bounded regular local account file required")
        validate_file_permissions(
            before, owner_uid=0, forbidden_mode_bits=0o7022, require_single_link=True,
        )
        chunks = []
        offset = 0
        while offset <= 1048576:
            part = os.pread(account_fd, 1048577 - offset, offset)
            if not part:
                break
            chunks.append(part)
            offset += len(part)
        data = b"".join(chunks)
        if len(data) != before.st_size or len(data) > 1048576:
            raise AccountLocationRefused("local account bytes changed")
        result = _parse_local_account(data, uid=uid, gid=gid)
        if _stamp(os.fstat(account_fd)) != _stamp(before):
            raise AccountLocationRefused("local account metadata changed")
        system_directory(root_fd)
        system_directory(etc_fd)
        for parent, name, fd in links:
            named = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if _identity(named) != _identity(os.fstat(fd)):
                raise AccountLocationRefused("local account namespace changed")
        if (os.getuid(), os.geteuid(), os.getgid(), os.getegid()) != (uid, uid, gid, gid):
            raise AccountLocationRefused("kernel identity changed")
    except BaseException as error:
        primary = error
    for record in reversed(records):
        if record["attempted"]:
            continue
        record["attempted"] = True
        try:
            if (record["identity"] is None
                    or _identity(os.fstat(record["fd"])) != record["identity"]):
                raise AccountLocationRefused("local account descriptor identity unknown")
            os.close(record["fd"])
        except BaseException as error:
            faults.append(error)
    # Defer all exception metadata until every owned retirement attempt.
    primary = exception_state(primary) if primary is not None else None
    faults = [exception_state(error) for error in faults]
    # The original parent supplies its already loaded terminal class, never
    # a request field. Avoid SDK/type lookup imports inside descriptor custody.
    def protected(error):
        return not isinstance(error, Exception) or isinstance(error, budget_type)

    selected = primary
    if primary is None or not protected(primary[0]):
        selected = next((item for item in faults if protected(item[0])),
                        primary or (faults[0] if faults else None))
    if selected is not None:
        raise BaseException.with_traceback(selected[0], selected[1])
    return result
