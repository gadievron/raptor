"""Operator registration of the account's journal root for ``record`` on Linux.

``raptor-audit record`` trusts only ``<account home>/.config/raptor/
journal-owner.json`` to say which data home holds the journal key, so that an
environment variable alone can never move it. This module is the only product
code that writes that file, and only for an explicit ``raptor-audit register``.
The strict reader is unchanged: it never creates, repairs or falls back.

An existing registration is never replaced, whatever its state. "Absent" means
ENOENT inside an opened, checked directory; every other error propagates.
"""
from __future__ import annotations

import json
import os
import secrets
import stat
import sys

from core.atomic_fs.directory import rename_without_replace
from core.config._journal_account_location import select_local_account_location
from core.config._journal_root_store import RetainedRootStore, RootStoreRefused, _absolute

_NAME = "journal-owner.json"
_DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


class JournalRegistrationRefused(RuntimeError):
    """Registration cannot be completed without weakening a check."""


def make_default_data_home_explicit() -> None:
    """Spell out the default every key reader already uses when XDG is unset.

    This grants nothing: the registration must still name the same root. An
    XDG_DATA_HOME that is present, even if empty or wrong, is left alone.
    """
    home = os.environ.get("HOME")
    if "XDG_DATA_HOME" not in os.environ and home and home.startswith("/"):
        os.environ["XDG_DATA_HOME"] = os.path.join(home, ".local", "share")


def _open_directory(path, uid, *, create_below=None, private=False):
    """Open each component without following links; return the last descriptor.

    Missing components are created 0700, and only strictly below create_below.
    """
    current = os.open("/", _DIRECTORY)
    try:
        walked = ""
        for name in ["", *_absolute(path).split("/")[1:]]:
            if name:
                parent, walked = current, walked + "/" + name
                try:
                    child = os.open(name, _DIRECTORY, dir_fd=parent)
                except FileNotFoundError:
                    if create_below is None or not walked.startswith(create_below + "/"):
                        raise
                    try:
                        os.mkdir(name, 0o700, dir_fd=parent)
                    except FileExistsError:
                        pass  # Another creator; the open below checks its result.
                    child = os.open(name, _DIRECTORY, dir_fd=parent)
                current = child
                os.close(parent)
            info = os.fstat(current)
            if info.st_uid not in (0, uid) or stat.S_IMODE(info.st_mode) & 0o6022:
                raise JournalRegistrationRefused(
                    f"{walked or '/'} must belong to you or root and not be group/other-writable")
        info = os.fstat(current)
        if private and (info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700):
            raise JournalRegistrationRefused(f"{path} must belong to you with mode 0700")
        return current
    except BaseException:
        os.close(current)
        raise


def _account():
    from core.llm.budget_errors import LLMBudgetExceededError
    account = select_local_account_location(budget_type=LLMBudgetExceededError)
    if account.uid == 0:
        raise JournalRegistrationRefused("record does not support the root account")
    return account


def _verify(account):
    """Ask the strict reader itself; it also requires XDG to equal the root."""
    store = RetainedRootStore(account.home, account.uid, owner_gid=account.gid)
    try:
        store.acquire()
        return str(store.selected_data_home)
    finally:
        faults = store.close_owned()
        if faults:
            raise faults[0]


def check_registration() -> str:
    """Return the registered root, or raise. Creates nothing."""
    make_default_data_home_explicit()
    return _verify(_account())


def _publish(directory, root):
    temporary = f".{_NAME}.{secrets.token_hex(8)}"
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(json.dumps({"version": 1, "journal_data_home": root}).encode("utf-8"))
            stream.flush()
            os.fsync(stream.fileno())
        # Descriptor-relative on both sides, and the kernel refuses any
        # occupied destination, so readers see nothing or the whole file.
        base = f"/proc/self/fd/{directory}/"
        rename_without_replace(base + temporary, base + _NAME)
    except BaseException:
        try:
            os.unlink(temporary, dir_fd=directory)
        except FileNotFoundError:
            pass
        raise
    os.fsync(directory)


def register_journal_root(data_home: str | None = None) -> tuple[str, bool]:
    """Register the root; return (root, whether this call created the file).

    Without data_home only the account database's default is accepted, so an
    inherited XDG_DATA_HOME cannot choose the root by itself.
    """
    if sys.platform != "linux":
        raise JournalRegistrationRefused("registration is used only on Linux")
    account = _account()
    default = account.home + "/.local/share"
    root = default if data_home is None else _absolute(data_home)
    make_default_data_home_explicit()
    current = os.environ.get("XDG_DATA_HOME")
    if current != root:
        raise JournalRegistrationRefused(
            f"this session's data home is {current!r}, not {root!r}. Unset XDG_DATA_HOME to use "
            "the default, or name a custom location with --data-home")

    directory = _open_directory(account.home + "/.config/raptor", account.uid,
                                create_below=account.home, private=True)
    try:
        try:
            os.stat(_NAME, dir_fd=directory, follow_symlinks=False)
            absent = False
        except FileNotFoundError:
            absent = True
        if not absent:
            try:
                return _verify(account), False
            except FileNotFoundError:
                pass  # Valid and matching, but its data directories are missing.
        # A custom root must already exist; only its raptor/ leaf is created.
        os.close(_open_directory(root + "/raptor", account.uid, private=True,
                                 create_below=account.home if root == default else root))
        # record refuses to create its key, so use the ordinary creator here.
        # It reads an existing key and never replaces one.
        from core.coverage import journal_mac
        if not journal_mac.key_usable():
            raise JournalRegistrationRefused(f"the journal key in {root}/raptor is not usable")
        if absent:
            try:
                _publish(directory, root)
            except FileExistsError:
                absent = False  # Another registration won; verify that one.
    finally:
        os.close(directory)
    if _verify(account) != root:
        raise RootStoreRefused("registered journal root differs from the requested one")
    return root, absent
