"""Registration on synthetic accounts: only the account home is redirected.

``core.testing.record_account`` explains the redirect. ``_confirm`` is replaced
here; test_journal_registration_cli.py types into the real one.
"""
import fcntl
import json
import os
import pty
import stat
import sys
import threading
import time
from types import SimpleNamespace

import pytest

from core.config._journal_root_store import RootStoreRefused
from core.security.file_policy import FilePermissionRefused
from core.startup import journal_registration as registration
from core.testing.record_account import redirect_account

pytestmark = [
    # Registration creates the journal key, which enrolls it for the process.
    pytest.mark.fresh_process,
    pytest.mark.skipif(
        sys.platform != "linux" or os.getuid() == 0,
        reason="record registration applies to non-root Linux accounts"),
]
Refused = registration.JournalRegistrationRefused


@pytest.fixture
def account(tmp_path, monkeypatch):
    # An unsafe directory above the account, as /tmp or a umask 002 checkout is.
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o777)
    home = shared / "home"
    home.mkdir(mode=0o700)
    redirect_account(home, patch=monkeypatch.setattr)
    monkeypatch.setenv("HOME", str(home))
    # setenv first, so teardown restores what the product code sets.
    monkeypatch.setenv("XDG_DATA_HOME", "unset-next")
    monkeypatch.delenv("XDG_DATA_HOME")
    monkeypatch.setenv("RAPTOR_OUT_DIR", str(tmp_path / "out"))
    monkeypatch.setenv("RAPTOR_REGISTRY_HOME", str(tmp_path / "registry"))
    return home


@pytest.fixture
def asked(account, monkeypatch):
    """Answer yes, and keep the paths that each question listed."""
    questions = []
    monkeypatch.setattr(registration, "_confirm", lambda root, paths: questions.append(
        [path.removeprefix(f"{account}/") for path in paths]))
    return questions


def private_directory(path):
    for directory in (*reversed(path.parents), path):
        if not directory.exists():
            directory.mkdir(mode=0o700)
    return path


def config(home):
    return private_directory(home / ".config/raptor")


def store(home):
    return private_directory(home / ".local/share/raptor")


def private_file(path, content=b""):
    path.write_bytes(content)
    path.chmod(0o600)
    return path


def material(home):
    """A usable key with its lock, as a running RAPTOR leaves them."""
    leaf = store(home)
    private_file(leaf / ".journal-mac.lock")
    return private_file(leaf / "journal-mac.key", b"k" * 32)


def registered(home):
    return private_file(config(home) / "journal-owner.json", json.dumps(
        {"version": 1, "journal_data_home": str(home / ".local/share")}).encode())


def state(path):
    info = path.lstat()  # Everything except atime, which reading may change.
    return (info.st_mode, info.st_ino, info.st_nlink, info.st_uid, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def tree(home):
    return {str(path.relative_to(home)): state(path) for path in home.rglob("*")}


def test_fresh_account_registers_default_once(account, asked):
    root, created = registration.register_journal_root()
    assert (root, created) == (str(account / ".local/share"), True)
    assert asked == [[
        ".config", ".config/raptor", ".local", ".local/share", ".local/share/raptor",
        ".local/share/raptor/journal-mac.key", ".local/share/raptor/.journal-mac.lock",
        ".config/raptor/journal-owner.json"]]
    assert sorted(tree(account)) == sorted(asked[0])
    path = account / ".config/raptor/journal-owner.json"
    assert json.loads(path.read_text()) == {"version": 1, "journal_data_home": root}
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    key = account / ".local/share/raptor/journal-mac.key"
    before = state(path), key.read_bytes()
    assert registration.register_journal_root() == (root, False)
    assert (state(path), key.read_bytes()) == before
    assert len(asked) == 1  # Nothing to create, so nothing to confirm.


def test_refused_confirmation_creates_nothing(account, monkeypatch):
    def refuse(root, paths):
        raise Refused("no")
    monkeypatch.setattr(registration, "_confirm", refuse)
    with pytest.raises(Refused, match="no"):
        registration.register_journal_root()
    assert tree(account) == {}


def test_confirmation_needs_the_foreground(monkeypatch):
    controller, terminal = pty.openpty()
    real = os.open
    monkeypatch.setattr(os, "open", lambda path, *args, **kwargs: (
        os.dup(terminal) if path == "/dev/tty" else real(path, *args, **kwargs)))
    monkeypatch.setattr(os, "tcgetpgrp", lambda fd: os.getpgrp() + 1)
    # Keep the waiting answer, so that a missing check fails instead of hanging.
    monkeypatch.setattr(registration.termios, "tcflush", lambda fd, queue: None)
    os.write(controller, b"register\n")
    try:
        with pytest.raises(Refused, match="foreground"):
            registration._confirm("/root", ["/root/raptor"])
    finally:
        os.close(controller)
        os.close(terminal)


def test_inherited_environment_cannot_choose_the_root(account, asked, tmp_path, monkeypatch):
    other = private_directory(tmp_path / "other")
    monkeypatch.setenv("XDG_DATA_HOME", str(other))
    with pytest.raises(Refused, match="data home"):
        registration.register_journal_root()
    assert tree(account) == tree(other) == {} and asked == []
    assert registration.register_journal_root(str(other)) == (str(other), True)


def test_other_home_does_not_match_the_account(account, asked, tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    with pytest.raises(Refused, match="data home"):
        registration.register_journal_root()
    assert tree(account) == {} and asked == []


@pytest.mark.parametrize("home", ["relative", "", None])
def test_unusable_home_refuses_before_anything_is_created(account, asked, monkeypatch, home):
    root = str(account / ".local/share")
    monkeypatch.setenv("XDG_DATA_HOME", root)
    if home is None:
        monkeypatch.delenv("HOME")
    else:
        monkeypatch.setenv("HOME", home)
    with pytest.raises(RootStoreRefused, match="absolute HOME"):
        registration.register_journal_root(root)
    assert tree(account) == {} and asked == []


def test_root_account_refuses(account, asked, monkeypatch):
    monkeypatch.setattr(registration, "select_local_account_location",
                        lambda **_: SimpleNamespace(uid=0, gid=0, home=str(account)))
    with pytest.raises(Refused, match="root account"):
        registration.register_journal_root()
    assert tree(account) == {} and asked == []


def test_missing_custom_root_is_not_created(account, asked, monkeypatch):
    # Inside the account home, where the default root's parents may be created.
    root = account / "data/custom"
    monkeypatch.setenv("XDG_DATA_HOME", str(root))
    with pytest.raises(Refused, match="data does not exist"):
        registration.register_journal_root(str(root))
    private_directory(root.parent)
    with pytest.raises(Refused, match="custom does not exist"):
        registration.register_journal_root(str(root))
    assert sorted(tree(account)) == ["data"] and asked == []


@pytest.mark.parametrize("kind", [
    "symlink", "dangling", "directory", "invalid", "other-root", "mode", "linked"])
def test_occupied_registration_is_never_replaced(account, asked, tmp_path, kind):
    path = config(account) / "journal-owner.json"
    good = json.dumps({"version": 1, "journal_data_home": str(account / ".local/share")})
    outside = tmp_path / "outside"
    if kind in ("symlink", "linked"):
        private_file(outside, good.encode())
    if kind in ("symlink", "dangling"):
        path.symlink_to(outside)
    elif kind == "linked":
        path.hardlink_to(outside)
    elif kind == "directory":
        path.mkdir()
    else:
        path.write_text({"invalid": "{", "mode": good, "other-root": json.dumps(
            {"version": 1, "journal_data_home": str(tmp_path)})}[kind])
        path.chmod(0o644 if kind == "mode" else 0o600)
    before = tree(account)
    expected = {"symlink": OSError, "dangling": OSError, "mode": FilePermissionRefused,
                "linked": FilePermissionRefused}
    with pytest.raises(expected.get(kind, RootStoreRefused)):
        registration.register_journal_root()
    assert tree(account) == before and asked == []


@pytest.mark.parametrize("mode", [0o000, 0o500, 0o755])
def test_unusable_config_directory_refuses(account, asked, mode):
    directory = config(account)
    directory.chmod(mode)
    try:
        with pytest.raises((PermissionError, Refused)):
            registration.register_journal_root()
        assert stat.S_IMODE(directory.stat().st_mode) == mode
    finally:
        directory.chmod(0o700)
    assert sorted(tree(account)) == [".config", ".config/raptor"] and asked == []


@pytest.mark.parametrize("mode", [0o500, 0o750, 0o755])
def test_data_directory_must_be_exactly_private(account, asked, mode):
    directory = store(account)
    directory.chmod(mode)
    with pytest.raises(Refused, match="share/raptor must belong to you with mode 0700"):
        registration.register_journal_root()
    assert not (account / ".config").exists() and asked == []


@pytest.mark.parametrize("parent", [".config", ".local/share"])
def test_unsafe_directory_from_a_racing_creator_refuses(account, asked, monkeypatch, parent):
    private_directory(account / parent)
    inode = (account / parent).stat().st_ino
    mkdir = os.mkdir

    def race(name, mode=0o777, *, dir_fd=None):
        mkdir(name, mode, dir_fd=dir_fd)
        if name == "raptor" and os.fstat(dir_fd).st_ino == inode:
            os.chmod(name, 0o755, dir_fd=dir_fd)
            raise FileExistsError(name)

    monkeypatch.setattr(os, "mkdir", race)
    with pytest.raises(Refused, match="raptor must belong to you with mode 0700"):
        registration.register_journal_root()
    assert not (account / ".config/raptor/journal-owner.json").exists()


@pytest.mark.parametrize("name", [".config", ".local"])
@pytest.mark.parametrize("problem", ["group-write", "other-write", "setgid", "owner"])
def test_unsafe_ancestor_refuses(account, asked, monkeypatch, name, problem):
    private_directory(account / name / ("raptor" if name == ".config" else "share"))
    ancestor = account / name
    if problem == "owner":
        inode, fstat = ancestor.stat().st_ino, os.fstat

        def foreign(fd):
            info = fstat(fd)
            if info.st_ino != inode:
                return info
            return os.stat_result((*tuple(info)[:4], os.getuid() + 1, *tuple(info)[5:]))
        monkeypatch.setattr(os, "fstat", foreign)
    else:
        ancestor.chmod({"group-write": 0o720, "other-write": 0o702, "setgid": 0o2700}[problem])
    before = tree(account)
    with pytest.raises(Refused, match=f"{name} must belong to you or root"):
        registration.register_journal_root()
    assert tree(account) == before and asked == []


@pytest.mark.parametrize("name", [".config", ".local"])
@pytest.mark.parametrize("dangling", [False, True])
def test_linked_ancestor_refuses(account, asked, tmp_path, name, dangling):
    outside = tmp_path / "outside"
    if not dangling:
        outside.mkdir(mode=0o700)
    (account / name).symlink_to(outside)
    with pytest.raises(OSError):
        registration.register_journal_root()
    assert sorted(tree(account)) == [name] and asked == []
    assert outside.exists() is not dangling


def test_unusable_key_blocks_publication_and_survives(account, asked):
    key = material(account)
    key.write_bytes(b"short")
    with pytest.raises(Refused, match="key"):
        registration.register_journal_root()
    assert key.read_bytes() == b"short"
    assert not (account / ".config/raptor/journal-owner.json").exists()


def damage(home, kind):
    if kind == "hard link":
        (home / "second").hardlink_to(home / ".local/share/raptor/journal-mac.key")
    else:
        (home / ".local/share/raptor/projects").mkdir(mode=0o700)
        (home / ".local/share/raptor/projects").chmod(0o755)


@pytest.mark.parametrize("kind", ["hard link", "readable subfolder"])
@pytest.mark.parametrize("already", [False, True])
def test_store_that_record_refuses_is_refused_before_asking(account, asked, kind, already):
    material(account)
    if already:
        registered(account)
    damage(account, kind)
    before = tree(account)
    with pytest.raises(Refused, match="record would refuse"):
        registration.register_journal_root()
    assert tree(account) == before and asked == []


@pytest.mark.parametrize("kind", ["hard link", "readable subfolder"])
def test_store_damaged_during_the_question_is_not_registered(account, monkeypatch, kind):
    material(account)
    monkeypatch.setattr(registration, "_confirm", lambda root, paths: damage(account, kind))
    with pytest.raises(Refused, match="record would refuse"):
        registration.register_journal_root()
    assert list((account / ".config/raptor").iterdir()) == []


def test_key_that_record_cannot_read_is_not_registered(account, asked, monkeypatch):
    monkeypatch.setattr("core.coverage.journal_mac.key_usable", lambda: True)
    with pytest.raises(OSError):
        registration.register_journal_root()
    assert list((account / ".config/raptor").iterdir()) == []


def test_registered_key_that_was_lost_is_never_replaced(account, asked):
    material(account).unlink()
    path = registered(account)
    before = tree(account)
    with pytest.raises(Refused, match="already registered, but the journal key .* is missing"):
        registration.register_journal_root()
    assert tree(account) == before and asked == []
    # The remedy in the message works, and only the operator can apply it.
    path.unlink()
    assert registration.register_journal_root()[1] is True


@pytest.mark.parametrize("place", ["out/run", "out/projects/p", "out/projects/p/run", "own/run"])
@pytest.mark.parametrize("name", [
    "review-journal.jsonl", "review-journal-index.json", ".audit-log.jsonl"])
def test_results_signed_with_a_lost_key_block_a_new_one(account, asked, tmp_path, place, name):
    projects = tmp_path / "registry/projects"
    projects.mkdir(parents=True)
    (projects / "own.json").write_text(json.dumps({"output_dir": str(tmp_path / "own")}))
    path = tmp_path / place / name
    path.parent.mkdir(parents=True)
    path.write_text('{"verdict": "clean"}\n{"verdict": "clean", "integrity": "00"}\n')
    with pytest.raises(Refused, match="signed with an earlier key") as refusal:
        registration.register_journal_root()
    assert str(path) in str(refusal.value) and tree(account) == {} and asked == []


def test_shared_lock_and_unsigned_results_do_not_block_a_first_key(account, asked, tmp_path):
    # Building a checklist leaves this lock without ever creating a journal key.
    material(account).unlink()
    path = tmp_path / "out/run/review-journal.jsonl"
    path.parent.mkdir(parents=True)
    path.write_text('{"verdict": "clean"}\n')
    assert registration.register_journal_root()[1] is True
    assert ".local/share/raptor/journal-mac.key" in asked[0]
    assert ".local/share/raptor/.journal-mac.lock" not in asked[0]


def test_looking_for_signed_results_creates_nothing(account, tmp_path):
    before = sorted(tmp_path.iterdir())
    assert registration._signed_results() is None
    assert sorted(tmp_path.iterdir()) == before


def test_missing_data_directory_of_a_registration_is_a_lost_key(account, asked):
    registered(account)
    with pytest.raises(Refused, match="journal-mac.key is missing"):
        registration.register_journal_root()
    assert not (account / ".local").exists() and asked == []


def test_missing_lock_is_the_only_thing_created(account, asked):
    key = material(account)
    registered(account)
    lock = key.parent / ".journal-mac.lock"
    lock.unlink()
    assert registration.register_journal_root()[1] is False
    assert asked == [[".local/share/raptor/.journal-mac.lock"]]
    assert lock.exists() and key.read_bytes() == b"k" * 32


def test_only_the_listed_paths_are_created(account, monkeypatch):
    key = material(account)
    lock = key.parent / ".journal-mac.lock"
    monkeypatch.setattr(registration, "_confirm", lambda root, paths: lock.unlink())
    with pytest.raises(Refused, match="changed while waiting"):
        registration.register_journal_root()
    assert not lock.exists()
    assert list((account / ".config/raptor").iterdir()) == []


def test_readable_models_configuration_is_refused_before_asking(account, asked, monkeypatch):
    models = private_file(config(account) / "models.json", b'{"models": []}')
    models.chmod(0o644)
    monkeypatch.setenv("RAPTOR_CONFIG", str(models))
    before = tree(account)
    with pytest.raises(Refused, match="models configuration"):
        registration.register_journal_root()
    assert tree(account) == before and asked == []


def test_strict_reader_checks_the_published_file(account, asked, tmp_path, monkeypatch):
    publish = registration._publish
    monkeypatch.setattr(registration, "_publish",
                        lambda directory, root: publish(directory, str(tmp_path)))
    with pytest.raises(RootStoreRefused, match="disagree"):
        registration.register_journal_root()


@pytest.mark.parametrize("umask", [0o000, 0o002, 0o277])
def test_caller_umask_does_not_change_the_modes(account, asked, umask):
    before = os.umask(umask)
    try:
        assert registration.register_journal_root()[1] is True
        assert os.umask(umask) == umask
    finally:
        os.umask(before)
    assert {stat.S_IMODE(mode) for mode, *_ in tree(account).values()} == {0o600, 0o700}


@pytest.fixture
def directory(account):
    fd = os.open(config(account), os.O_RDONLY | os.O_DIRECTORY)
    yield fd
    os.close(fd)


@pytest.mark.parametrize("kind", ["file", "dangling", "symlink", "directory"])
def test_publication_refuses_any_occupied_name(account, directory, tmp_path, kind):
    path, outside = account / ".config/raptor/journal-owner.json", tmp_path / "outside"
    if kind == "symlink":
        outside.write_text("kept")
    if kind == "file":
        path.write_text("kept")
    elif kind == "directory":
        path.mkdir()
    else:
        path.symlink_to(outside)
    before = state(path)
    with pytest.raises(FileExistsError):
        registration._publish(directory, "/root")
    assert state(path) == before and os.listdir(path.parent) == ["journal-owner.json"]
    if kind == "dangling":
        assert not outside.exists()
    elif kind != "directory":
        assert path.read_text() == "kept"


def test_publication_is_durable_and_leaves_nothing_after_a_crash(account, directory, monkeypatch):
    path, events = account / ".config/raptor/journal-owner.json", []
    fsync, link = os.fsync, os.link

    def record_fsync(fd):
        info = os.fstat(fd)
        events.append(("directory", path.exists()) if stat.S_ISDIR(info.st_mode)
                      else ("file", info.st_nlink, os.readlink(f"/proc/self/fd/{fd}"),
                            info.st_size, stat.S_IMODE(info.st_mode)))
        fsync(fd)

    def crash(*args, **kwargs):
        # Everything is on disk by now, yet the directory shows no name.
        assert os.listdir(path.parent) == []
        raise KeyboardInterrupt

    monkeypatch.setattr(os, "fsync", record_fsync)
    monkeypatch.setattr(os, "link", crash)
    before = os.umask(0o377)
    try:
        with pytest.raises(KeyboardInterrupt):
            registration._publish(directory, "/root")
        assert os.listdir(path.parent) == [] and len(events) == 1
        monkeypatch.setattr(os, "link", link)
        registration._publish(directory, "/root")
    finally:
        os.umask(before)
    content = json.dumps({"version": 1, "journal_data_home": "/root"})
    assert path.read_text() == content
    (kind, links, _, size, mode), last = events[1:]
    assert (kind, links, size, mode) == ("file", 0, len(content), 0o600)
    assert last == ("directory", True)


def test_concurrent_publication_has_one_winner(account, directory):
    barrier, outcomes = threading.Barrier(8), []

    def publish(index):
        barrier.wait()
        try:
            registration._publish(directory, f"/root-{index}")
            outcomes.append(f"/root-{index}")
        except FileExistsError:
            outcomes.append(None)

    threads = [threading.Thread(target=publish, args=(index,)) for index in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    winners = [root for root in outcomes if root]
    assert len(outcomes) == 8 and len(winners) == 1
    path = account / ".config/raptor/journal-owner.json"
    assert json.loads(path.read_text())["journal_data_home"] == winners[0]
    assert os.listdir(path.parent) == ["journal-owner.json"]


def test_register_waits_for_another_one_then_gives_up(account, asked, directory, monkeypatch):
    fcntl.flock(directory, fcntl.LOCK_EX)
    monkeypatch.setattr(registration, "_LOCK_WAIT_SECONDS", 0.2)
    started = time.monotonic()
    with pytest.raises(Refused, match="still running"):
        registration.register_journal_root()
    assert time.monotonic() - started >= 0.2
    assert sorted(tree(account)) == [".config", ".config/raptor"]
    fcntl.flock(directory, fcntl.LOCK_UN)
    assert registration.register_journal_root()[1] is True


@pytest.mark.parametrize("value", ["", "relative", "/elsewhere"])
def test_explicit_default_never_overrides_a_present_value(monkeypatch, value):
    monkeypatch.setenv("XDG_DATA_HOME", value)
    registration.make_default_data_home_explicit()
    assert os.environ["XDG_DATA_HOME"] == value
