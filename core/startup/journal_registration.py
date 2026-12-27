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
import shlex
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
        reason = _store_problem(f"{root}/raptor", account.uid) or str(error)
        raise JournalRegistrationRefused(
            f"record would refuse {root}/raptor: {reason}") from error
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


def _wrong_size(root):
    """Refusal for a key that a stopped program or a full disk left incomplete."""
    from core.coverage import journal_mac
    path = f"{root}/raptor/{_KEY}"
    info = os.lstat(path)
    if not stat.S_ISREG(info.st_mode) or info.st_size == journal_mac._KEY_LEN:
        return None  # The store check describes anything that is not a file.
    return JournalRegistrationRefused(
        f"the journal key {path} has {info.st_size} bytes instead of {journal_mac._KEY_LEN}, so "
        "it cannot be used, and it was not replaced. If another RAPTOR program is running, let "
        "it finish and try again. Otherwise restore the key from a backup. If there is none, "
        "remove that file yourself, then run `raptor-audit register` again")


def _is_signed(path):
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(info.st_mode):
        raise JournalRegistrationRefused(f"{path} is not a regular file")
    with open(path, "rb") as stream:
        return any(b'"integrity"' in line for line in stream)


def _subfolders(folder):
    with os.scandir(folder) as stream:
        # A dangling link may lead to a disk that is not mounted: keep it.
        return sorted(entry.path for entry in stream
                      if entry.is_dir() or (entry.is_symlink() and not os.path.exists(entry.path)))


def _signed_results():
    """Return (a result file signed with a journal key or None, missing folders).

    Looks in the output folder and the projects RAPTOR knows: a run, or a
    project and its runs. Results moved elsewhere cannot be found. Anything
    that exists but cannot be read is a refusal, never "no results"; a folder
    that does not exist is returned, so that the operator is told.
    """
    from core.audit.record import AUDIT_LOG_FILENAME
    from core.config import RaptorConfig
    from core.coverage.journal import INDEX_FILENAME, JOURNAL_FILENAME
    from core.json import load_json
    from core.project.registry_home import projects_dir
    out = str(RaptorConfig.get_out_dir())
    missing = []
    current = out
    try:
        projects = [out] if os.path.lexists(out) or os.environ.get(RaptorConfig.ENV_OUT_DIR) else []
        try:
            projects += _subfolders(current := os.path.join(out, "projects"))
        except FileNotFoundError:
            pass
        # Not ProjectManager: constructing one creates the registry directory.
        current = str(projects_dir())
        try:
            records = sorted(name for name in os.listdir(current) if name.endswith(".json"))
        except FileNotFoundError:
            records = []
            if os.path.islink(current) or os.path.islink(os.path.dirname(current)):
                missing.append(current)
        for name in records:
            current = str(projects_dir() / name)
            project = load_json(current, strict=True)
            folder = project.get("output_dir") if isinstance(project, dict) else None
            if not isinstance(folder, str) or not folder:
                raise JournalRegistrationRefused("the project record names no output_dir")
            if os.path.isabs(folder):
                projects.append(folder)
            else:  # Relative to wherever the project was used from.
                missing.append(f"{folder} (from {current})")
        for project in dict.fromkeys(projects):
            current = project
            try:
                folders = [project, *_subfolders(project)]
            except FileNotFoundError:
                missing.append(project)
                continue
            for folder in folders:
                current = folder
                if not os.path.exists(folder):
                    missing.append(folder)
                    continue
                # A trail split into several files always keeps the first name.
                for name in (JOURNAL_FILENAME, INDEX_FILENAME, AUDIT_LOG_FILENAME):
                    if _is_signed(current := os.path.join(folder, name)):
                        return current, missing
    except (OSError, ValueError, JournalRegistrationRefused) as error:
        raise JournalRegistrationRefused(
            f"there is no journal key, and {current} could not be checked for results signed "
            f"with an earlier one ({error}). No key was created. Make it readable, or repair or "
            "remove it if you no longer need it, then run `raptor-audit register` again") from error
    return None, list(dict.fromkeys(missing))


def _unready_key(root):
    """Why a registered account's key cannot be read, or None."""
    store = f"{root}/raptor"
    if not os.path.lexists(f"{store}/{_KEY}"):
        return _missing_key(root, "this account is registered")
    if not os.path.lexists(f"{store}/{_LOCK}"):
        return JournalRegistrationRefused(
            f"{store}/{_LOCK} is missing; run `raptor-audit register` to create it")
    return _wrong_size(root)


def check_registered_key(root) -> None:
    """The key half of ``register --check``, inside record's own invocation.

    Custody is the same as record's first read. Nothing is created.
    """
    from core.coverage import journal_mac
    problem = _unready_key(root)
    if problem is not None:
        raise problem
    with journal_mac.existing_key_verification(
        expected_data_home=Path(root), out_dir=_outside_directory(),
        require_material_custody=True,
    ):
        pass


def _item_problem(path, info, uid, *, private=True, exact=None):
    """Say what is wrong with one file or directory, and how to put it right."""
    quoted, mode = shlex.quote(path), stat.S_IMODE(info.st_mode)
    if stat.S_ISLNK(info.st_mode):
        return f"{path} is a symbolic link; it must be a real file or directory"
    folder = stat.S_ISDIR(info.st_mode)
    if not folder and not stat.S_ISREG(info.st_mode):
        return f"{path} is neither a file nor a directory"
    if info.st_uid != uid and (private or info.st_uid != 0):
        return f"{path} belongs to user id {info.st_uid}, not to you"
    if not private:
        return (f"{path} has mode {mode:04o}, which lets others change it. If that is not "
                f"intended, run `chmod ug-s,go-w {quoted}`" if mode & 0o6022 else None)
    if mode & 0o6077 or (exact is not None and mode != exact):
        # A numeric mode does not clear setgid on a directory.
        wanted = "600" if not folder else "ug-s,u=rwx,go=" if mode & 0o6000 else "700"
        return (f"{path} has mode {mode:04o}, which record does not accept. "
                f"Run `chmod {wanted} {quoted}`")
    if not folder and info.st_nlink != 1:
        return (f"{path} has {info.st_nlink} hard links. Remove its other names, so that only "
                "this one is left")
    return None


def _store_problem(store, uid):
    """Name the first item in the data folder that record refuses, or None."""
    from core.security import _private_key_store as limits
    pending, entries, directories, largest = [(store, 0)], 0, 1, {}
    problem = _item_problem(store, os.lstat(store), uid)
    if problem:
        return problem
    while pending:
        folder, depth = pending.pop()
        if depth > limits._DEPTH_CAP:
            return f"{folder} is more than {limits._DEPTH_CAP} folders deep, the most record accepts"
        with os.scandir(folder) as stream:
            for entry in stream:
                info = entry.stat(follow_symlinks=False)
                problem = _item_problem(entry.path, info, uid)
                if problem:
                    return problem
                entries += 1
                largest[folder] = largest.get(folder, 0) + 1
                if stat.S_ISDIR(info.st_mode):
                    directories += 1
                    pending.append((entry.path, depth + 1))
    for count, cap, what in ((entries, limits._ENTRY_CAP, "files and folders"),
                             (directories, limits._DIRECTORY_CAP, "folders")):
        if count > cap:
            folder = max(largest, key=largest.get)
            return (f"{store} holds {count} {what}, and record accepts at most {cap}. Most are in "
                    f"{folder} ({largest[folder]}). With no RAPTOR session active, move what you "
                    f"no longer need out of {store}, but never a file whose name ends in .key")
    return None


def _wrong_home(account):
    """Explain a default data home that follows a HOME other than the account's."""
    home = os.environ.get("HOME")
    if home != account.home and os.environ.get("XDG_DATA_HOME") == f"{home}/.local/share":
        return (f"HOME is {home!r}, but this account's home directory is {account.home!r}. "
                f"Set HOME={shlex.quote(account.home)} and try again")
    return None


def _metadata(path):
    """fstat, as record's own checks use; a link is described, not followed."""
    fd = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        return os.fstat(fd)
    finally:
        os.close(fd)


def explain_refusal(selected_root) -> str | None:
    """Name what stands in record's way, after its own checks have refused.

    Those checks name no path. This reads only file metadata, and it decides
    nothing: without an explanation the refusal still stands.
    """
    try:
        account = _account()
        config = f"{account.home}/.config/raptor"
        for path, options in (
                (account.home, {"private": False}), (f"{account.home}/.config", {"private": False}),
                (config, {"exact": 0o700}), (f"{config}/{_NAME}", {"exact": 0o600})):
            if os.path.lexists(path):
                problem = _item_problem(path, _metadata(path), account.uid, **options)
                if problem:
                    return problem
        if selected_root is None:
            problem = _wrong_home(account)
            if problem:
                return problem
        root = _absolute(str(selected_root or os.environ.get("XDG_DATA_HOME")))
        for parent in (*reversed(Path(root).parents), Path(root)):
            if os.path.lexists(parent):
                problem = _item_problem(str(parent), _metadata(parent), account.uid, private=False)
                if problem:
                    return problem
        if os.path.lexists(f"{root}/raptor"):
            problem = _store_problem(f"{root}/raptor", account.uid)
            if problem:
                return problem
        if selected_root is not None:
            problem = _unready_key(root)
            return None if problem is None else str(problem)
    except (OSError, RuntimeError, ValueError):
        pass
    return None


def _survey(account, root, below):
    """Look at what exists, create nothing, and return
    (registered, absent paths, result folders that could not be checked)."""
    absent, unchecked = [], []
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
        signed, unchecked = _signed_results()
        if signed is not None:
            raise _missing_key(root, f"{signed} was signed with an earlier key")
        absent.append(f"{store}/{_KEY}")
    else:
        problem = _wrong_size(root)
        if problem is not None:
            raise problem
    if not lock:
        absent.append(f"{store}/{_LOCK}")
    if not registered:
        absent.append(f"{config}/{_NAME}")
    return registered, absent, unchecked


def _require_unnamed_files(account, absent):
    """Refuse before asking if the registration could not be published there."""
    path = account.home + "/.config/raptor"
    while path in absent:
        path = os.path.dirname(path)
    directory = _open_directory(path, account.uid)
    try:
        os.close(os.open(".", os.O_WRONLY | os.O_TMPFILE | os.O_CLOEXEC, 0o600, dir_fd=directory))
    except OSError as error:
        raise JournalRegistrationRefused(
            f"the registration cannot be created safely in {path} ({error.strerror}). You need "
            "write access, and a file system that supports unnamed temporary files (O_TMPFILE), "
            "as ext4, XFS, Btrfs and tmpfs do. Nothing was created") from error
    finally:
        os.close(directory)


def _typed_at_terminal(question):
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
        termios.tcflush(terminal, termios.TCIFLUSH)  # Only answers typed after the question.
        prompt = f"{question}\nType {_ANSWER} to continue, anything else to stop: ".encode(
            "utf-8", "backslashreplace")
        while prompt:
            prompt = prompt[os.write(terminal, prompt):]
        answer = os.read(terminal, 256)
    except (OSError, termios.error) as error:
        raise JournalRegistrationRefused(
            "the terminal could not be used for confirmation. Nothing was created") from error
    finally:
        os.close(terminal)
    return answer.strip() == _ANSWER.encode()


def _confirm(root, paths, unchecked=(), *, confirmer=None):
    """Show what will be created and require approval, or refuse.

    ``confirmer`` is for RAPTOR code that shows the same question elsewhere,
    such as an on-screen approval; it returns True only for a person's yes. No
    command-line option, environment variable or file may ever select it.
    """
    def shown(path):
        return f"  {sanitise_for_terminal(path, max_len=4096)}"
    lines = ["This registers where `raptor-audit record` keeps this account's journal key.",
             f"Data home: {sanitise_for_terminal(root, max_len=4096)}",
             "It will create:", *map(shown, paths)]
    if f"{root}/raptor/{_KEY}" in paths:
        lines += ["The journal key is new. Results signed with any earlier key will need "
                  "review again.", "Continue only with no RAPTOR session active."]
    if unchecked:
        lines += ["These result folders were not found, so they could not be checked for "
                  "results signed with an earlier key:", *map(shown, unchecked),
                  "If one is on a disk that is not mounted, stop and mount it first."]
    try:
        approved = (confirmer or _typed_at_terminal)("\n".join(lines))
    except KeyboardInterrupt:
        raise JournalRegistrationRefused("interrupted. Nothing was created") from None
    if approved is not True:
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


def _make_durable(account, root, below):
    """Put the key and every directory on the way to it on disk.

    Otherwise a power failure could keep the registration but lose the key.
    """
    config, store = f"{account.home}/.config/raptor", f"{root}/raptor"
    directory = _open_directory(store, account.uid, private=True)
    try:
        key = os.open(_KEY, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
        try:
            os.fsync(key)
        finally:
            os.close(key)
    finally:
        os.close(directory)
    for path, top in ((store, below), (config, account.home)):
        for folder in (path, *map(str, Path(path).parents)):
            directory = _open_directory(folder, account.uid)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
            if folder == top:
                break


def register_journal_root(data_home: str | None = None, *, confirmer=None) -> tuple[str, bool]:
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
        raise JournalRegistrationRefused(_wrong_home(account) or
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
    registered, approved, unchecked = _survey(account, root, below)
    if f"{root}/raptor" not in approved:
        # Refuse before asking. This may run only twice in one process: the
        # metadata owner keeps a small lifetime budget, and main needs one.
        _check_store(account, root)
    if not approved:
        _check_key(root)
        return root, False
    if not registered:
        _require_unnamed_files(account, approved)
    _confirm(root, approved, unchecked, confirmer=confirmer)

    directory = None
    mask = os.umask(0o077)  # A stricter one would create files record refuses.
    try:
        directory = _open_directory(account.home + "/.config/raptor", account.uid,
                                    create_below=account.home, private=True)
        _serialise(directory)
        # The answer covers only what was shown; look again now that no other
        # register can change it.
        registered, absent, missing = _survey(account, root, below)
        if not (set(absent) <= set(approved) and set(missing) <= set(unchecked)):
            raise JournalRegistrationRefused(
                "the files changed while waiting for confirmation; run register again")
        os.close(_open_directory(root + "/raptor", account.uid, private=True, create_below=below))
        from core.coverage import journal_mac
        if f"{root}/raptor/{_KEY}" in absent:
            # record refuses to create its key, so use the ordinary creator
            # here. It reads an existing key and never replaces one.
            if not journal_mac.key_usable():
                raise (os.path.lexists(f"{root}/raptor/{_KEY}") and _wrong_size(root)
                       or JournalRegistrationRefused(
                           f"the journal key in {root}/raptor is not usable; it was not replaced"))
        elif f"{root}/raptor/{_LOCK}" in absent:
            # The key was there a moment ago. Never call its creator: if the
            # key has vanished since, _check_key below must refuse.
            with journal_mac._journal_material_use(Path(root), writer=True):
                pass
        _check_store(account, root)
        _check_key(root)
        if not registered:
            _make_durable(account, root, below)
            _publish(directory, root)
    finally:
        os.umask(mask)
        if directory is not None:
            os.close(directory)
    if _verify(account) != root:
        raise RootStoreRefused("registered journal root differs from the requested one")
    return root, not registered
