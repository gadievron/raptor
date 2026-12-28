"""RAPTOR's own folders are created private under every umask."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import threading

import pytest

from core.security import private_folder
from core.security.private_folder import ensure_private_folder, open_folder_remedy
from core.testing.standalone_cli import standalone_cli_env

_REPO = Path(__file__).resolve().parents[3]
UMASKS = [0o000, 0o002, 0o022, 0o077]


def _mode(path):
    return stat.S_IMODE(os.lstat(path).st_mode)


@pytest.fixture(params=UMASKS, ids=oct)
def umask(request):
    previous = os.umask(request.param)
    try:
        yield request.param
    finally:
        os.umask(previous)


def test_every_new_folder_is_private(tmp_path, umask):
    ensure_private_folder(tmp_path / "share/raptor/sessions.d")
    for name in ("share", "share/raptor", "share/raptor/sessions.d"):
        assert _mode(tmp_path / name) == 0o700


@pytest.mark.parametrize("mode", [0o755, 0o775, 0o700])
def test_existing_folders_keep_their_mode(tmp_path, umask, mode):
    shared, own = tmp_path / "share", tmp_path / "share/raptor"
    own.mkdir(parents=True)
    shared.chmod(mode)
    own.chmod(mode)
    ensure_private_folder(own)
    ensure_private_folder(own / "keys")
    assert (_mode(shared), _mode(own), _mode(own / "keys")) == (mode, mode, 0o700)


def test_inherited_group_bit_is_removed(tmp_path):
    tmp_path.chmod(0o2755)
    ensure_private_folder(tmp_path / "raptor")
    assert _mode(tmp_path / "raptor") == 0o700


def test_relative_path(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    ensure_private_folder("a/b")
    assert _mode(tmp_path / "a") == _mode(tmp_path / "a/b") == 0o700


def test_existing_link_to_a_folder_is_followed(tmp_path):
    (tmp_path / "disk").mkdir()
    (tmp_path / "share").symlink_to(tmp_path / "disk")
    ensure_private_folder(tmp_path / "share/raptor")
    assert _mode(tmp_path / "disk/raptor") == 0o700


@pytest.mark.parametrize("below", ["", "keys"])
def test_dangling_link_is_refused(tmp_path, below):
    (tmp_path / "raptor").symlink_to(tmp_path / "elsewhere")
    with pytest.raises(OSError):
        ensure_private_folder(tmp_path / "raptor" / below)
    assert not (tmp_path / "elsewhere").exists()


def test_file_in_the_way_is_refused(tmp_path):
    (tmp_path / "raptor").write_text("")
    with pytest.raises(OSError):
        ensure_private_folder(tmp_path / "raptor")


@pytest.mark.parametrize("planted", ["link", "folder"])
def test_name_that_appears_during_creation(tmp_path, monkeypatch, planted):
    other = tmp_path / "other"
    other.mkdir()
    real = os.mkdir

    def raced(name, *args, **kwargs):
        if planted == "link":
            os.symlink(other, tmp_path / "raptor")
        else:
            real(tmp_path / "raptor", 0o755)
        raise FileExistsError(name)

    monkeypatch.setattr(private_folder.os, "mkdir", raced)
    if planted == "link":
        with pytest.raises(OSError):
            ensure_private_folder(tmp_path / "raptor")
    else:
        ensure_private_folder(tmp_path / "raptor")
        assert _mode(tmp_path / "raptor") & 0o055  # Not ours, so unchanged.


def test_new_folder_of_another_user_is_refused(tmp_path, monkeypatch):
    uid = os.geteuid()
    monkeypatch.setattr(private_folder.os, "geteuid", lambda: uid + 1)
    with pytest.raises(PermissionError, match="foreign owner"):
        ensure_private_folder(tmp_path / "raptor")


def test_mode_that_does_not_hold_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(private_folder.os, "fchmod", lambda *_args: None)
    # The new folder starts with another mode on every system; only Linux
    # would inherit a set-group-ID bit from the parent.
    before = os.umask(0o100)
    try:
        with pytest.raises(PermissionError, match="cannot be made private"):
            ensure_private_folder(tmp_path / "raptor")
    finally:
        os.umask(before)


def test_parallel_creation(tmp_path):
    errors = []

    def create():
        try:
            ensure_private_folder(tmp_path / "a/b/c")
        except OSError as error:
            errors.append(error)

    threads = [threading.Thread(target=create) for _ in range(16)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not errors
    assert _mode(tmp_path / "a") == _mode(tmp_path / "a/b/c") == 0o700


def test_remedy_names_the_folder_and_the_command(tmp_path):
    folder = tmp_path / "my raptor"
    folder.mkdir()
    folder.chmod(0o775)
    info = folder.stat()
    assert open_folder_remedy(folder, info).endswith(f"(mode 0775). Run: chmod 700 '{folder}'")
    assert open_folder_remedy(folder, info, shared=True).endswith(f"chmod go-w '{folder}'")


@pytest.mark.parametrize("shared", [False, True])
@pytest.mark.parametrize("mode", [0o755, 0o775, 0o2700, 0o2775])
def test_remedy_command_works(tmp_path, mode, shared):
    folder = tmp_path / "raptor"
    folder.mkdir()
    folder.chmod(mode)
    command = open_folder_remedy(folder, folder.stat(), shared=shared).split("Run: ")[1]
    subprocess.run(["sh", "-c", command], check=True)
    assert _mode(folder) & (0o6022 if shared else 0o7077) == 0


_WRITERS = r'''
import sys
from pathlib import Path
name = sys.argv[1]
if name == "project":
    from core.project.project import ProjectManager
    ProjectManager()
elif name == "session":
    from core.project import sessions
    assert sessions._ensure_dir()
elif name == "journal key":
    from core.coverage import journal_mac
    assert journal_mac._load_or_create_key()
elif name in ("other key", "strict key"):
    from core.security.mac_key import load_or_create_key
    assert load_or_create_key(
        Path.home() / ".local/share/raptor/other-mac.key", key_len=32, warn=print,
        cooperative_material=name == "strict key")
elif name == "corpus history":
    from core.audit.corpus import history
    history._append_records(history.store_path(), [{"a": 1}])
elif name == "heap ledger":
    from packages.joern import heap_ledger
    heap_ledger._admit_locked(heap_ledger._ledger_path(), 1024, derived=True, pid=1, row_id="0" * 32)
elif name == "protected session":
    from core.startup import install_guard
    install_guard.prepare_session_registry("claude")
elif name == "title":
    from core.project.session_titles import request_title, state_directory
    request_title(state_directory(), "claude", "abc", "title", None)
elif name == "consent":
    from packages.exploitability_validation import trust_consent
    assert trust_consent._write_mint_state("slot")
elif name == "fuzzing memory":
    from packages.autonomous.memory import FuzzingMemory
    FuzzingMemory()
else:
    # These use the account's home, not HOME.
    import types
    from core.sandbox import disable_consent, host_consent, telemetry_mac
    account = types.SimpleNamespace(pw_dir=str(Path.home()))
    if name == "sandbox consent":
        disable_consent.pwd = types.SimpleNamespace(getpwuid=lambda uid: account)
        disable_consent._mint_nonce()
    elif name == "telemetry key":
        telemetry_mac.pwd = types.SimpleNamespace(getpwuid=lambda uid: account)
        assert telemetry_mac._load_or_create_key()
    else:
        raise SystemExit("unknown writer")
'''


@pytest.mark.parametrize("mask", UMASKS, ids=oct)
@pytest.mark.parametrize("writer", [
    "project", "session", "journal key", "other key", "strict key", "corpus history", "heap ledger",
    "protected session", "title", "consent",
    "fuzzing memory", "sandbox consent", "telemetry key"])
def test_first_writer_leaves_private_folders(writer, mask):
    # The first command decides the mode of the shared data folder.
    with standalone_cli_env() as env:
        home = Path(env["HOME"])
        env.update(PYTHONPATH=str(_REPO))
        env.pop("RAPTOR_REGISTRY_HOME", None)
        done = subprocess.run(
            [sys.executable, "-c", _WRITERS, writer], cwd=_REPO, env=env, umask=mask,
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
        assert done.returncode == 0, done.stderr
        folders = [folder for top in (home / ".local", home / ".raptor")
                   if top.is_dir() for folder in (top, *top.rglob("*"))
                   if folder.is_dir() and not folder.is_symlink()]
        assert folders
        assert {str(folder): oct(_mode(folder)) for folder in folders} == {
            str(folder): "0o700" for folder in folders}


@pytest.mark.parametrize("source, line", [
    ("bin/raptor", 'mkdir -p -m 700 "$_sessions_dir"'),
    ("libexec/raptor-sage-setup", 'mkdir -p "$(dirname "$ROWMAC_KEY")"'),
])
def test_shell_writers_cover_the_parents(tmp_path, source, line):
    command, = [text.strip() for text in (_REPO / source).read_text().splitlines()
                if line in text]
    command = command.removeprefix("if ").removesuffix("; then")
    target = tmp_path / "share/raptor/sessions.d"
    subprocess.run(
        [shutil.which("bash"), "-c", '_rp() { "$@"; }; ' + command], check=True, umask=0o002,
        env={"PATH": os.environ["PATH"], "_sessions_dir": str(target),
             "ROWMAC_KEY": str(target / "key")})
    assert _mode(tmp_path / "share/raptor") == _mode(target) == 0o700


def test_setup_hint_creates_a_private_folder():
    # An old LiteLLM config is converted by RAPTOR itself, without such a hint.
    text = (_REPO / "docs/llm.md").read_text()
    assert "mkdir -p -m 700 ~/.config/raptor" in text
    assert "sets an existing\n`~/.config/raptor` to mode 700 when it starts" in text
    for name in ("docs/llm.md", "README.md", "core/llm/detection.py", "core/llm/litellm_migration.py"):
        assert "mkdir -p ~/.config/raptor" not in (_REPO / name).read_text(), name


@pytest.mark.linux_native  # Only the Linux record journal takes this lock.
@pytest.mark.parametrize("mode", [0o755, 0o775])
def test_material_lock_and_store_name_the_folder(tmp_path, mode):
    from core.security.file_policy import FilePermissionRefused
    from core.security._journal_material_lock import JournalMaterialLock
    folder = tmp_path / "raptor"
    folder.mkdir()
    folder.chmod(mode)
    lock = JournalMaterialLock(str(tmp_path), writer=True)
    try:
        if mode == 0o775:
            with pytest.raises(FilePermissionRefused, match=f"chmod 700 {folder}"):
                lock.acquire()
        else:
            lock.acquire()
    finally:
        lock.close_owned()
    assert _mode(folder) == mode


@pytest.mark.linux_native  # The key guard refuses the folder; see the next test.
def test_run_start_names_an_existing_open_folder(tmp_path):
    with standalone_cli_env() as env:
        home = Path(env["HOME"])
        folder = home / ".local/share/raptor"
        folder.mkdir(parents=True)
        folder.chmod(0o755)
        env.update(_RAPTOR_TRUSTED="1")
        env.pop("RAPTOR_DIR", None)
        # A run inside a session signs its worker record and its target. The
        # second signature is refused, so give the run a session wherever this
        # test runs: a parent whose process name is that of the harness.
        session = tmp_path / "claude"
        session.symlink_to("/bin/sh")
        command = [str(session), "-c", '"$@"; exit $?', "session",
                   sys.executable, str(_REPO / "libexec/raptor-run-lifecycle"), "start", "scan",
                   "--target", str(tmp_path)]

        def start(name):
            return subprocess.run(
                [*command, "--out", str(home / name)], cwd=home, env=env, umask=0o022,
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)

        refused = start("first")
        assert refused.returncode != 0
        assert f"chmod 700 {folder}" in refused.stderr
        assert _mode(folder) == 0o755
        folder.chmod(0o700)
        accepted = start("second")
        assert accepted.returncode == 0, accepted.stderr


def test_run_start_accepts_an_existing_folder_on_macos(tmp_path):
    """macOS has no key guard at launch: readable by others is no refusal."""
    as_macos = ("import ctypes.util, runpy, sys, urllib.request; sys.platform = 'darwin'; "
                "sys.argv = sys.argv[1:]; runpy.run_path(sys.argv[0], run_name='__main__')")
    with standalone_cli_env() as env:
        home = Path(env["HOME"])
        folder = home / ".local/share/raptor"
        folder.mkdir(parents=True)
        folder.chmod(0o755)
        env.update(_RAPTOR_TRUSTED="1")
        env.pop("RAPTOR_DIR", None)
        env.pop("XDG_DATA_HOME", None)  # Else RAPTOR leaves the folder alone anyway.
        started = subprocess.run(
            [sys.executable, "-c", as_macos, str(_REPO / "libexec/raptor-run-lifecycle"),
             "start", "scan", "--target", str(tmp_path), "--out", str(home / "run")],
            cwd=home, env=env, umask=0o022, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=120)
        assert started.returncode == 0, started.stderr
        assert _mode(folder) == 0o755


def test_folder_is_never_open_for_a_moment(tmp_path, monkeypatch, umask):
    monkeypatch.setattr(private_folder.os, "fchmod", lambda *_args: pytest.fail("too late"))
    ensure_private_folder(tmp_path / "a/b")
    assert _mode(tmp_path / "a") == _mode(tmp_path / "a/b") == 0o700


def test_private_store_names_the_folder(tmp_path):
    from core.security.mac_key import ExistingKeyRefused
    from core.security._private_key_store import _SelectedStoreDenial
    store = object.__new__(_SelectedStoreDenial)
    store.uid, store.store_path = os.geteuid(), str(tmp_path / "raptor")
    for name in ("raptor", "raptor/keys"):
        (tmp_path / name).mkdir()
        (tmp_path / name).chmod(0o755)
        with pytest.raises(ExistingKeyRefused, match=f"chmod 700 {tmp_path / name}$"):
            store._private_directory((tmp_path / name).stat(), str(tmp_path / name))
    (tmp_path / "raptor").chmod(0o775)
    with pytest.raises(ExistingKeyRefused, match=f"chmod 700 {tmp_path}/raptor$"):
        store._ancestor((tmp_path / "raptor").stat(), str(tmp_path / "raptor"))
    tmp_path.chmod(0o775)
    with pytest.raises(ExistingKeyRefused, match=f"chmod go-w {tmp_path}$"):
        store._ancestor(tmp_path.stat(), str(tmp_path))


def test_title_folder_that_is_open_is_named(tmp_path):
    from core.project.session_titles import request_title
    folder = tmp_path / "titles"
    folder.mkdir()
    folder.chmod(0o755)
    with pytest.raises(PermissionError, match=f"chmod 700 {folder}$"):
        request_title(folder, "claude", "abc", "title", None)
    assert _mode(folder) == 0o755


@pytest.mark.parametrize(("name", "mode", "shown"), [
    ("home/share/raptor", 0o755, "chmod 700 "), ("home/share", 0o775, "chmod go-w "),
    ("home/share", 0o755, ""), ("home/share/raptor", 0o700, "")])
def test_folder_that_stops_a_key_is_named(tmp_path, name, mode, shown):
    tmp_path.chmod(0o700)
    (tmp_path / "home/share/raptor").mkdir(mode=0o700, parents=True)
    for folder in ("home", "home/share"):
        (tmp_path / folder).chmod(0o700)
    (tmp_path / name).chmod(mode)
    found = private_folder.open_key_folder(tmp_path / "home/share/raptor/some.key")
    assert found.endswith(f"{shown}{tmp_path / name}") if shown else found == ""
