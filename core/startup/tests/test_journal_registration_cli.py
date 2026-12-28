"""The real ``raptor-audit register`` and ``record`` on a stand-in account."""
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import pty
import select
import subprocess
import sys
import termios
import time

import pytest

from core.coverage import journal_mac
from core.testing import record_account
from core.testing.standalone_cli import standalone_cli_env

pytestmark = [
    pytest.mark.skipif(sys.platform != "linux" or os.getuid() == 0,
                       reason="record registration applies to non-root Linux accounts"),
    # Several real CLI starts per test; far below this unless a prompt hangs.
    pytest.mark.wall_budget(60),
]
_CLI = Path(__file__).resolve().parents[3] / "libexec/raptor-audit"
_PROMPT = b"anything else to stop: "
_DEADLINE = 50


class Account:
    def __init__(self, base, env):
        # An unsafe directory above the account, as /tmp or a umask 002 checkout is.
        shared = base / "shared"
        shared.mkdir()
        shared.chmod(0o777)
        self.home, self.out, self.target = shared / "home", base / "run", base / "target"
        for directory in (self.home, self.out, self.target):
            directory.mkdir(mode=0o700)
        (self.target / "a.c").write_text("int f(int a) {\n  return a + 1;\n}\n")
        self.store = self.home / ".local/share/raptor"
        self.registration = self.home / ".config/raptor/journal-owner.json"
        # Unset XDG_DATA_HOME is the ordinary case.
        self.env = {name: value for name, value in env.items() if name != "XDG_DATA_HOME"}
        self.env.update(HOME=str(self.home), RAPTOR_OUT_DIR=str(base))

    def provision(self):
        """What a completed registration leaves."""
        for path in (self.store, self.registration.parent):
            for directory in (path.parent.parent, path.parent, path):
                directory.mkdir(mode=0o700, exist_ok=True)
        for path, content in (
                (self.store / "journal-mac.key", b"k" * 32),
                (self.store / ".journal-mac.lock", b""),
                (self.registration, json.dumps({
                    "version": 1, "journal_data_home": str(self.store.parent)}).encode())):
            path.write_bytes(content)
            path.chmod(0o600)

    def argv(self, *args):
        return [sys.executable, "-B", record_account.__file__, str(self.home), str(self.home),
                str(_CLI), *args]

    def run(self, *args, env=(), **kwargs):
        """No controlling terminal: a new session never acquires one here."""
        if "input" not in kwargs:
            kwargs["stdin"] = subprocess.DEVNULL
        return subprocess.run(
            self.argv(*args), env={**self.env, **dict(env)}, start_new_session=True,
            capture_output=True, text=True, check=False, timeout=_DEADLINE, **kwargs)

    def record(self, **kwargs):
        return self.run("record", "--out", str(self.out), "--target", str(self.target),
                        "--file", "a.c", "--function", "f", "--status", "clean",
                        "--body", "checked", **kwargs)

    def rows(self):
        path = self.out / "review-journal.jsonl"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def tree(self):
        """Everything below the home except access times, which reading may change."""
        found = {}
        for path in self.home.rglob("*"):
            info = path.lstat()
            found[str(path.relative_to(self.home))] = (
                info.st_mode, info.st_ino, info.st_nlink, info.st_mtime_ns, info.st_ctime_ns,
                path.read_bytes() if path.is_file() else None)
        return found


class Terminal:
    """One CLI process whose controlling terminal is not its stdin."""

    def __init__(self, account, *args, typeahead=b""):
        self.controller, terminal = pty.openpty()
        self.output = b""
        if typeahead:
            os.write(self.controller, typeahead)
        self.process = subprocess.Popen(
            account.argv("register", *args), env=account.env, stdin=subprocess.DEVNULL,
            stdout=terminal, stderr=terminal, start_new_session=True,
            preexec_fn=lambda: fcntl.ioctl(terminal, termios.TIOCSCTTY, 0))
        os.close(terminal)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        if self.process.poll() is None:
            self.process.kill()
        self.process.wait()
        os.close(self.controller)

    def read(self, until=None):
        deadline = time.monotonic() + _DEADLINE
        while until is None or until not in self.output:
            assert select.select([self.controller], [], [], max(0, deadline - time.monotonic()))[0], (
                self.output.decode())
            try:
                data = os.read(self.controller, 4096)
            except OSError:  # The last holder of the terminal has gone.
                data = b""
            if not data:
                assert until is None, self.output.decode()
                break
            self.output += data

    def answer(self, text):
        os.write(self.controller, text.encode() + b"\n")

    def finish(self):
        self.read()
        return self.process.wait(_DEADLINE), self.output.decode().replace("\r\n", "\n")


@pytest.fixture
def account(tmp_path):
    with standalone_cli_env() as env:
        yield Account(tmp_path, env)


def test_register_then_record_writes_a_signed_row(account):
    # /audit starts with gaps, which leaves the shared lock but no journal key.
    gaps = account.run("gaps", "--out", str(account.out), "--target", str(account.target))
    assert gaps.returncode == 0, gaps.stderr
    assert not (account.store / "journal-mac.key").exists()
    early = account.tree()
    before = account.run("register", "--check")
    assert before.returncode == 1 and "raptor-audit register" in before.stderr
    assert account.tree() == early
    with Terminal(account) as terminal:
        terminal.read(_PROMPT)
        assert account.tree() == early
        terminal.answer("register")
        status, output = terminal.finish()
    assert status == 0, output
    created = [str(account.home / name) for name in account.tree().keys() - early.keys()]
    assert created and all(f"  {path}\n" in output for path in created)

    state = account.tree()
    check = account.run("register", "--check")
    assert (check.returncode, account.tree()) == (0, state), check.stderr
    context = account.run("context", "--out", str(account.out), "--target", str(account.target),
                          "--file", "a.c", "--function", "f")
    assert context.returncode == 0, context.stderr
    result = account.record()
    assert result.returncode == 0, result.stderr
    [row] = account.rows()
    assert (row["file"], row["function"], row["verdict"]) == ("a.c", "f", "clean")
    key = (account.store / "journal-mac.key").read_bytes()
    message = journal_mac._mac_message(journal_mac.row_sha256(row))
    assert row["integrity"] == hmac.new(key, message, hashlib.sha256).hexdigest()


@pytest.mark.parametrize("args", [(), ("--data-home", "HOME/.local/share")])
def test_piped_answer_cannot_register(account, args):
    args = [value.replace("HOME", str(account.home)) for value in args]
    result = account.run("register", *args, input="register\n" * 3)
    assert result.returncode == 1 and "person at a terminal" in result.stderr
    assert account.tree() == {}


@pytest.mark.parametrize("answer", ["", "yes", "register now", "REGISTER"])
def test_any_other_answer_creates_nothing(account, answer):
    # What was typed before the question does not count as an answer.
    with Terminal(account, typeahead=b"register\n") as terminal:
        terminal.read(_PROMPT)
        terminal.answer(answer)
        status, output = terminal.finish()
    assert status == 1 and "not confirmed. Nothing was created" in output
    assert account.tree() == {}


def test_interrupt_at_the_question_creates_nothing(account):
    with Terminal(account) as terminal:
        terminal.read(_PROMPT)
        os.write(terminal.controller, b"\x03")
        status, output = terminal.finish()
    assert status == 1 and "interrupted. Nothing was created" in output
    assert "Traceback" not in output and account.tree() == {}


def test_interrupt_after_the_answer_says_what_may_have_happened(account):
    config = account.registration.parent
    for directory in (config.parent, config):
        directory.mkdir(mode=0o700)
    held = os.open(config, os.O_RDONLY)
    try:
        fcntl.flock(held, fcntl.LOCK_EX)  # Makes the confirmed command wait.
        with Terminal(account) as terminal:
            terminal.read(_PROMPT)
            terminal.answer("register")
            opened, deadline = Path(f"/proc/{terminal.process.pid}/fd"), time.monotonic() + 9
            while str(config) not in [os.readlink(fd) for fd in opened.iterdir() if fd.is_symlink()]:
                assert time.monotonic() < deadline
                time.sleep(0.02)
            os.write(terminal.controller, b"\x03")
            status, output = terminal.finish()
    finally:
        os.close(held)
    assert status == 130 and "register was interrupted" in output
    assert "Traceback" not in output and not account.registration.exists()


@pytest.mark.parametrize("option", ["--che", "--data=/x", "--yes", "--force", "--confirmer=x"])
def test_no_abbreviation_or_bypass_option(account, option):
    result = account.run("register", option)
    assert result.returncode == 2 and "unrecognized arguments" in result.stderr
    assert account.tree() == {}


def test_registered_account_needs_no_terminal(account):
    account.provision()
    state = account.tree()
    result = account.run("register")
    assert result.returncode == 0 and "already registered" in result.stdout, result.stderr
    assert account.tree() == state


@pytest.mark.parametrize("kind", [
    "hard link", "readable subfolder", "key deleted", "key cut short", "readable store",
    "readable configuration"])
def test_check_and_register_refuse_whatever_record_refuses(account, kind):
    account.provision()
    if kind == "hard link":
        (account.home / "second").hardlink_to(account.store / "journal-mac.key")
    elif kind == "key deleted":
        (account.store / "journal-mac.key").unlink()
    elif kind == "key cut short":
        (account.store / "journal-mac.key").write_bytes(b"k" * 16)
    elif kind == "readable store":
        account.store.chmod(0o755)
    elif kind == "readable configuration":
        account.registration.parent.chmod(0o755)
    else:
        (account.store / "projects").mkdir()
        (account.store / "projects").chmod(0o755)
    state = account.tree()
    # RAPTOR repairs its default folder at startup, but not a chosen one.
    env = {"XDG_DATA_HOME": str(account.store.parent)} if kind == "readable store" else {}
    results = [account.record(env=env), account.run("register", "--check", env=env),
               account.run("register", env=env)]
    assert [result.returncode for result in results] == [1, 1, 1]
    assert all("ERROR" in result.stderr and not result.stdout for result in results)
    expected = {
        "hard link": f"{account.store}/journal-mac.key has 2 hard links",
        "readable subfolder": f"Run `chmod 700 {account.store}/projects`",
        "key deleted": f"{account.store}/journal-mac.key is missing",
        "key cut short": f"{account.store}/journal-mac.key has 16 bytes instead of 32",
        "readable store": f"{account.store} has mode 0755",
        "readable configuration": f"{account.registration.parent} has mode 0755",
    }[kind]
    for result in results[:3 if kind not in ("readable store", "readable configuration") else 2]:
        assert result.stderr.count(expected) == 1, result.stderr
    if kind.startswith("readable"):
        assert "chmod 700" in results[2].stderr
    assert account.tree() == state and account.rows() == []


@pytest.mark.parametrize("kind", ["wrong XDG", "empty XDG", "relative HOME", "mismatched"])
def test_record_still_refuses_a_changed_selection(account, kind):
    account.provision()
    other = account.home / "other"
    (other / "raptor").mkdir(mode=0o700, parents=True)
    other.chmod(0o700)
    env = {"wrong XDG": {"XDG_DATA_HOME": str(other)}, "empty XDG": {"XDG_DATA_HOME": ""},
           "relative HOME": {"HOME": "home", "XDG_DATA_HOME": str(account.store.parent)},
           "mismatched": {}}[kind]
    if kind == "mismatched":
        account.registration.write_text(json.dumps(
            {"version": 1, "journal_data_home": str(other)}))
    state = account.tree()
    for result in (account.record(env=env), account.run("register", "--check", env=env)):
        assert result.returncode == 1
        assert ("disagree" if kind in ("wrong XDG", "mismatched") else "absolute HOME and XDG"
                ) in result.stderr
    assert account.tree() == state and account.rows() == []


def test_two_registers_at_once_make_one_registration(account):
    with Terminal(account) as first, Terminal(account) as second:
        for terminal in (first, second):
            terminal.read(_PROMPT)
        for terminal in (first, second):
            terminal.answer("register")
        results = [first.finish(), second.finish()]
    assert [status for status, _ in results] == [0, 0], results
    assert sum("registered now" in output for _, output in results) == 1
    assert sum("already registered" in output for _, output in results) == 1
    assert os.listdir(account.registration.parent) == ["journal-owner.json"]


def test_check_joins_the_material_lock_like_record(account):
    account.provision()
    with (account.store / ".journal-mac.lock").open() as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)  # As a program that is changing the key does.
        busy = account.run("register", "--check")
    assert busy.returncode == 1 and "ERROR" in busy.stderr, busy.stdout
    assert account.run("register", "--check").returncode == 0
