"""Operator registration of the account's journal root for ``record`` on Linux.

``raptor-audit record`` trusts only ``<account home>/.config/raptor/
journal-owner.json`` to say which data home holds the journal key, so that an
environment variable alone can never move it. This module is the only product
code that writes that file, and only for an explicit ``raptor-audit register``
confirmed at the caller's controlling terminal. The strict reader is unchanged:
it never creates, repairs or falls back.

An existing registration is never replaced, whatever its state. "Absent" means
ENOENT inside an opened, checked directory; every other error propagates.
"""
from __future__ import annotations

import fcntl
import json
import os
import stat
import sys
import termios
import time
from pathlib import Path
from types import SimpleNamespace

from core.config._journal_account_location import select_local_account_location
from core.config._journal_root_store import (
    RetainedRootStore, RootStoreRefused, _absolute, _environment_absolute,
)
from core.security.log_sanitisation import sanitise_for_terminal

_NAME = "journal-owner.json"
_KEY = "journal-mac.key"
_LOCK = ".journal-mac.lock"
_DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_ANSWER = "register"
# A competing register holds the lock only for file work, never while its
# operator is being asked, so a long wait means something else is wrong.
_LOCK_WAIT_SECONDS = 10.0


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


def _open_directory(path, uid, *, create_below=None, private=False, missing=None):
    """Open each component without following links; return the last descriptor.

    Missing components are created 0700, and only strictly below create_below.
    With a ``missing`` list nothing is created: the absent components are added
    to it and None is returned.
    """
    parts = _absolute(path).split("/")[1:]
    current = os.open("/", _DIRECTORY)
    try:
        for depth in range(len(parts) + 1):
            walked = "/" + "/".join(parts[:depth])
            if depth:
                parent, name = current, parts[depth - 1]
                try:
                    child = os.open(name, _DIRECTORY, dir_fd=parent)
                except FileNotFoundError:
                    if create_below is None or not walked.startswith(create_below + "/"):
                        raise JournalRegistrationRefused(f"{walked} does not exist") from None
                    if missing is not None:
                        missing.extend("/" + "/".join(parts[:end])
                                       for end in range(depth, len(parts) + 1))
                        os.close(current)
                        return None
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
                    f"{walked} must belong to you or root and not be group/other-writable")
        info = os.fstat(current)
        if private and (info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700):
            raise JournalRegistrationRefused(
                f"{path} must belong to you with mode 0700. If it is yours, `chmod 700` it")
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


def _present(name, directory):
    try:
        os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def registration_absent() -> bool:
    """Whether the account has no registration at all; only chooses a hint."""
    try:
        os.lstat(f"{_account().home}/.config/raptor/{_NAME}")
    except FileNotFoundError:
        return True
    except (OSError, RuntimeError, ValueError):
        pass
    return False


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


def _check_store(account, root):
    """Run record's own private-store inventory before anything is published.

    ``record`` installs this from a published registration. The checks need
    only the account and root, which registration has already validated.
    """
    from core.security import mac_key
    from core.security._private_key_store import _SelectedStoreDenial
    owner = _SelectedStoreDenial(
        SimpleNamespace(
            data_home=root, uid=account.uid, gid=account.gid, pid=os.getpid(),
            environment=(os.environ.get("HOME"), os.environ.get("XDG_DATA_HOME"))),
        f"{account.home}/.config/raptor/{_NAME}")
    try:
        owner.acquire()
    except mac_key.ExistingKeyRefused as error:
        raise JournalRegistrationRefused(
            f"record would refuse {root}/raptor: {error}. Everything in it must belong to you, "
            "with no group/other access and no second hard link") from error
    finally:
        faults = mac_key._retire_key_fd_records(owner.records)
        if faults:
            raise faults[0]


def _outside_directory():
    """A directory for the key reader's output argument; it is only stat'ed."""
    return Path(__file__).resolve().parent


def _check_key(root):
    """Read the existing key as record does, except for the published origin."""
    from core.coverage import journal_mac
    with journal_mac._journal_material_use(Path(root), writer=False), \
            journal_mac.existing_key_verification(
                expected_data_home=Path(root), out_dir=_outside_directory()):
        pass


def _missing_key(root, reason):
    return JournalRegistrationRefused(
        f"{reason}, but the journal key {root}/raptor/{_KEY} is missing. Results signed with it "
        "can no longer be verified, so no replacement was created. Restore the key from a "
        "backup. If it is gone for good, move the earlier results out of RAPTOR's output "
        "folders, remove any journal-owner.json registration yourself, then run "
        "`raptor-audit register` again; RAPTOR will have to review them again")


def _signed_results():
    """Return one result file signed with a journal key, or None.

    Looks in the output folder and the projects RAPTOR knows: a run, or a
    project and its runs. Results moved elsewhere cannot be found.
    """
    from core.audit.record import AUDIT_LOG_FILENAME
    from core.config import RaptorConfig
    from core.coverage.journal import INDEX_FILENAME, JOURNAL_FILENAME
    from core.json import load_json
    from core.project.registry_home import projects_dir
    out = RaptorConfig.get_out_dir()
    folders = [out, *out.glob("projects/*")]
    # Not ProjectManager: constructing one creates the registry directory.
    for record in projects_dir().glob("*.json"):
        project = load_json(record)
        if isinstance(project, dict) and isinstance(project.get("output_dir"), str):
            folders.append(Path(project["output_dir"]))
    for folder in dict.fromkeys(folders):
        # A trail split into several files always keeps the first name.
        for name in (JOURNAL_FILENAME, INDEX_FILENAME, AUDIT_LOG_FILENAME):
            for path in (*folder.glob(name), *folder.glob(f"*/{name}")):
                if not stat.S_ISREG(path.lstat().st_mode):
                    continue
                with path.open("rb") as stream:
                    if any(b'"integrity"' in line for line in stream):
                        return path
    return None


def check_registered_key(root) -> None:
    """The key half of ``register --check``, inside record's own invocation.

    Custody is the same as record's first read. Nothing is created.
    """
    from core.coverage import journal_mac
    store = os.open(f"{root}/raptor", _DIRECTORY)
    try:
        if not _present(_KEY, store):
            raise _missing_key(root, "this account is registered")
        if not _present(_LOCK, store):
            raise JournalRegistrationRefused(
                f"{root}/raptor/{_LOCK} is missing; run `raptor-audit register` to create it")
    finally:
        os.close(store)
    with journal_mac.existing_key_verification(
        expected_data_home=Path(root), out_dir=_outside_directory(),
        require_material_custody=True,
    ):
        pass


def _survey(account, root, below):
    """Look at what exists, create nothing, and return (registered, absent paths)."""
    absent = []
    registered = False
    config = account.home + "/.config/raptor"
    directory = _open_directory(
        config, account.uid, create_below=account.home, private=True, missing=absent)
    if directory is not None:
        try:
            registered = _present(_NAME, directory)
        finally:
            os.close(directory)
    if registered:
        try:
            _verify(account)
        except FileNotFoundError:
            pass  # Valid and matching; the missing directories are reported below.

    store = f"{root}/raptor"
    key = lock = False
    directory = _open_directory(
        store, account.uid, create_below=below, private=True, missing=absent)
    if directory is not None:
        try:
            key, lock = _present(_KEY, directory), _present(_LOCK, directory)
        finally:
            os.close(directory)
    if not key:
        # The lock proves nothing: RAPTOR's other keys share it.
        if registered:
            raise _missing_key(root, "this account is already registered")
        signed = _signed_results()
        if signed is not None:
            raise _missing_key(root, f"{signed} was signed with an earlier key")
        absent.append(f"{store}/{_KEY}")
    if not lock:
        absent.append(f"{store}/{_LOCK}")
    if not registered:
        absent.append(f"{config}/{_NAME}")
    return registered, absent


def _confirm(root, paths):
    """Get a typed answer from the controlling terminal, never from stdin.

    This stops a caller that has only pipes. It cannot stop a program that
    allocates its own pseudo-terminal and types the answer into it.
    """
    try:
        terminal = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY | os.O_CLOEXEC)
    except OSError as error:
        raise JournalRegistrationRefused(
            "register must be confirmed by a person at a terminal, and this process has none. "
            "Nothing was created. Run it yourself in a terminal window") from error
    try:
        if os.tcgetpgrp(terminal) != os.getpgrp():
            raise JournalRegistrationRefused(
                "register must run in the foreground of its terminal. Nothing was created")
        lines = ["This registers where `raptor-audit record` keeps this account's journal key.",
                 f"Data home: {sanitise_for_terminal(root, max_len=4096)}", "It will create:"]
        lines += [f"  {sanitise_for_terminal(path, max_len=4096)}" for path in paths]
        if f"{root}/raptor/{_KEY}" in paths:
            lines += ["The journal key is new. Results signed with any earlier key will need "
                      "review again.", "Continue only with no RAPTOR session active."]
        lines.append(f"Type {_ANSWER} to continue, anything else to stop: ")
        termios.tcflush(terminal, termios.TCIFLUSH)  # Only answers typed after the question.
        prompt = "\n".join(lines).encode("utf-8", "backslashreplace")
        while prompt:
            prompt = prompt[os.write(terminal, prompt):]
        answer = os.read(terminal, 256)
    except (OSError, termios.error) as error:
        raise JournalRegistrationRefused(
            "the terminal could not be used for confirmation. Nothing was created") from error
    finally:
        os.close(terminal)
    if answer.strip() != _ANSWER.encode():
        raise JournalRegistrationRefused("not confirmed. Nothing was created")


def _serialise(directory):
    """Let one register at a time create; closing the descriptor releases it."""
    deadline = time.monotonic() + _LOCK_WAIT_SECONDS
    while True:
        try:
            fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            if time.monotonic() >= deadline:
                raise JournalRegistrationRefused("another register is still running") from None
            time.sleep(0.05)


def _publish(directory, root):
    """Create the registration complete or not at all, never over anything.

    The file has no name until its bytes are on disk, so a crash leaves nothing
    behind. link() then refuses any occupied name, dangling symlinks included.
    """
    fd = os.open(".", os.O_WRONLY | os.O_TMPFILE | os.O_CLOEXEC, 0o600, dir_fd=directory)
    with os.fdopen(fd, "wb") as stream:
        os.fchmod(fd, 0o600)  # The strict reader needs exactly 0600 under any umask.
        stream.write(json.dumps({"version": 1, "journal_data_home": root}).encode("utf-8"))
        stream.flush()
        os.fsync(fd)
        os.link(f"/proc/self/fd/{fd}", _NAME, dst_dir_fd=directory, follow_symlinks=True)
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
    _environment_absolute(os.environ.get("HOME"))  # The strict reader needs it too.
    make_default_data_home_explicit()
    current = os.environ.get("XDG_DATA_HOME")
    if current != root:
        raise JournalRegistrationRefused(
            f"this session's data home is {current!r}, not {root!r}. Unset XDG_DATA_HOME to use "
            "the default, or name a custom location with --data-home")
    from core.security import mac_key
    try:
        # Record also requires a safe models configuration, if there is one.
        mac_key._normal_register_models_configuration(required=False)
    except mac_key.ExistingKeyRefused as error:
        raise JournalRegistrationRefused(
            "record would refuse the models configuration file (RAPTOR_CONFIG, or "
            "~/.config/raptor/models.json). It must be a regular file that belongs to you, "
            "with mode 0600 and no second hard link, in a directory with mode 0700") from error

    # A custom root must already exist; only its raptor/ leaf is created.
    below = account.home if root == default else root
    registered, approved = _survey(account, root, below)
    if f"{root}/raptor" not in approved:
        # Refuse before asking. This may run only twice in one process: the
        # metadata owner keeps a small lifetime budget, and main needs one.
        _check_store(account, root)
    if not approved:
        _check_key(root)
        return root, False
    _confirm(root, approved)

    directory = None
    mask = os.umask(0o077)  # A stricter one would create files record refuses.
    try:
        directory = _open_directory(account.home + "/.config/raptor", account.uid,
                                    create_below=account.home, private=True)
        _serialise(directory)
        # The answer covers only what was shown; look again now that no other
        # register can change it.
        registered, absent = _survey(account, root, below)
        if not set(absent) <= set(approved):
            raise JournalRegistrationRefused(
                "the files changed while waiting for confirmation; run register again")
        os.close(_open_directory(root + "/raptor", account.uid, private=True, create_below=below))
        if absent:
            # record refuses to create its key, so use the ordinary creator
            # here. It reads an existing key and never replaces one.
            from core.coverage import journal_mac
            if not journal_mac.key_usable():
                raise JournalRegistrationRefused(
                    f"the journal key in {root}/raptor is not usable; it was not replaced")
        _check_store(account, root)
        _check_key(root)
        if not registered:
            _publish(directory, root)
    finally:
        os.umask(mask)
        if directory is not None:
            os.close(directory)
    if _verify(account) != root:
        raise RootStoreRefused("registered journal root differs from the requested one")
    return root, not registered
