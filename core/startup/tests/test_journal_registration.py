"""Registration on synthetic accounts: only the account-home lookup is redirected.

The strict reader refuses any group/other-writable ancestor, which rules out
/tmp, so these accounts live under the checkout's ignored out/ directory.
"""
import dataclasses
import json
import os
import stat
import sys
import tempfile
import threading
from pathlib import Path

import pytest

from core.config import _journal_account_location as location
from core.config._journal_root_store import RootStoreRefused
from core.security.file_policy import FilePermissionRefused
from core.startup import journal_registration as registration

pytestmark = [
    # Registration creates the journal key, which enrolls it for the process.
    pytest.mark.fresh_process,
    pytest.mark.skipif(
        sys.platform != "linux" or os.getuid() == 0,
        reason="record registration applies to non-root Linux accounts"),
]


@pytest.fixture
def tmp_path():
    parent = Path(__file__).resolve().parents[3] / "out"
    parent.mkdir(mode=0o755, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="journal-registration-", dir=parent) as name:
        for ancestor in (Path(name), *Path(name).parents):
            assert not ancestor.stat().st_mode & 0o022, f"unsafe test ancestor: {ancestor}"
        yield Path(name)


@pytest.fixture
def account(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    original = location._parse_local_account
    monkeypatch.setattr(location, "_parse_local_account", lambda data, **ids: dataclasses.replace(
        original(data, **ids), home=str(home)))
    monkeypatch.setenv("HOME", str(home))
    # setenv first, so teardown restores what the product code sets.
    monkeypatch.setenv("XDG_DATA_HOME", "unset-next")
    monkeypatch.delenv("XDG_DATA_HOME")
    return home


def config(home):
    directory = home / ".config/raptor"
    directory.mkdir(mode=0o700, parents=True)
    return directory


def test_fresh_account_registers_default_once(account):
    with pytest.raises(FileNotFoundError):
        registration.check_registration()
    assert list(account.iterdir()) == []
    root, created = registration.register_journal_root()
    assert (root, created) == (str(account / ".local/share"), True)
    path = account / ".config/raptor/journal-owner.json"
    assert json.loads(path.read_text()) == {"version": 1, "journal_data_home": root}
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert os.listdir(path.parent) == ["journal-owner.json"]
    key = account / ".local/share/raptor/journal-mac.key"
    before = path.stat(), key.read_bytes()
    assert registration.register_journal_root() == (root, False)
    assert (path.stat(), key.read_bytes()) == before
    assert registration.check_registration() == root


def test_inherited_environment_cannot_choose_the_root(account, tmp_path, monkeypatch):
    other = tmp_path / "other"
    other.mkdir(mode=0o700)
    monkeypatch.setenv("XDG_DATA_HOME", str(other))
    with pytest.raises(registration.JournalRegistrationRefused, match="data home"):
        registration.register_journal_root()
    assert list(account.iterdir()) == [] and list(other.iterdir()) == []
    assert registration.register_journal_root(str(other)) == (str(other), True)
    monkeypatch.delenv("XDG_DATA_HOME")
    with pytest.raises(RootStoreRefused, match="disagree"):
        registration.check_registration()


def test_other_home_does_not_match_the_account(account, tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    with pytest.raises(registration.JournalRegistrationRefused, match="data home"):
        registration.register_journal_root()
    assert list(account.iterdir()) == []


@pytest.mark.parametrize("kind", ["symlink", "dangling", "directory", "invalid", "other-root", "mode"])
def test_occupied_registration_is_never_replaced(account, tmp_path, kind):
    path = config(account) / "journal-owner.json"
    good = json.dumps({"version": 1, "journal_data_home": str(account / ".local/share")})
    outside = tmp_path / "outside"
    if kind == "symlink":
        outside.write_text(good)
        outside.chmod(0o600)
    if kind in ("symlink", "dangling"):
        path.symlink_to(outside)
    elif kind == "directory":
        path.mkdir()
    else:
        path.write_text({"invalid": "{", "mode": good, "other-root": json.dumps(
            {"version": 1, "journal_data_home": str(tmp_path)})}[kind])
        path.chmod(0o644 if kind == "mode" else 0o600)
    before = path.lstat()
    expected = {"symlink": OSError, "dangling": OSError, "mode": FilePermissionRefused}
    with pytest.raises(expected.get(kind, RootStoreRefused)):
        registration.register_journal_root()
    assert path.lstat() == before
    assert os.listdir(path.parent) == ["journal-owner.json"]
    assert not (account / ".local").exists()


@pytest.mark.parametrize("mode", [0o000, 0o500, 0o755])
def test_unusable_config_directory_refuses(account, mode):
    directory = config(account)
    directory.chmod(mode)
    try:
        with pytest.raises((PermissionError, registration.JournalRegistrationRefused)):
            registration.register_journal_root()
        assert stat.S_IMODE(directory.stat().st_mode) == mode
    finally:
        directory.chmod(0o700)
    assert list(directory.iterdir()) == [] and not (account / ".local").exists()


@pytest.mark.parametrize("name", [".config", ".local"])
@pytest.mark.parametrize("dangling", [False, True])
def test_linked_ancestor_refuses(account, tmp_path, name, dangling):
    outside = tmp_path / "outside"
    if not dangling:
        outside.mkdir(mode=0o700)
    (account / name).symlink_to(outside)
    with pytest.raises(OSError):
        registration.register_journal_root()
    assert not (account / ".config/raptor/journal-owner.json").exists()
    assert outside.exists() is not dangling


def test_unusable_key_blocks_publication_and_survives(account):
    config(account)
    leaf = account / ".local/share/raptor"
    leaf.mkdir(mode=0o700, parents=True)
    key = leaf / "journal-mac.key"
    key.write_bytes(b"short")
    key.chmod(0o600)
    with pytest.raises(registration.JournalRegistrationRefused, match="key"):
        registration.register_journal_root()
    assert key.read_bytes() == b"short"
    assert list((account / ".config/raptor").iterdir()) == []


def test_concurrent_publication_has_one_winner(account):
    directory = os.open(config(account), os.O_RDONLY | os.O_DIRECTORY)
    barrier, outcomes = threading.Barrier(8), []

    def publish(index):
        barrier.wait()
        try:
            registration._publish(directory, f"/root-{index}")
            outcomes.append(f"/root-{index}")
        except FileExistsError:
            outcomes.append(None)

    threads = [threading.Thread(target=publish, args=(index,)) for index in range(8)]
    try:
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    finally:
        os.close(directory)
    winners = [root for root in outcomes if root]
    assert len(outcomes) == 8 and len(winners) == 1
    path = account / ".config/raptor/journal-owner.json"
    assert json.loads(path.read_text())["journal_data_home"] == winners[0]
    assert os.listdir(path.parent) == ["journal-owner.json"]


@pytest.mark.parametrize("value", ["", "relative", "/elsewhere"])
def test_explicit_default_never_overrides_a_present_value(monkeypatch, value):
    monkeypatch.setenv("XDG_DATA_HOME", value)
    registration.make_default_data_home_explicit()
    assert os.environ["XDG_DATA_HOME"] == value
