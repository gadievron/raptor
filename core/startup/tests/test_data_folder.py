"""``~/.local/share/raptor`` is made private at startup like the config folder.

Same conditions and same code; the cases that differ are here.
"""

import stat
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from core.startup.tests.test_config_folder import (
    _CALL,
    _LAUNCH,
    _LINE as _CONFIG_LINE,
    _START,
    _home,
    _real_run,
    assert_ran,
)

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux key guard")

_LINE = "RAPTOR: set ~/.local/share/raptor to mode 0700"


@pytest.fixture
def home():
    with _home() as value:
        value.env.pop("XDG_DATA_HOME")  # Set, it would be a chosen location.
        value.data = value.path / ".local/share/raptor"
        value.data.mkdir(parents=True)
        yield value


def _mode(path):
    return stat.S_IMODE(path.lstat().st_mode)


def _assert_fixed(home, done, command=None):
    assert_ran(done, command)
    assert _mode(home.data) == 0o700
    assert done.stderr.count(_LINE) == 1 and _LINE not in done.stdout


def _assert_untouched(home, done, mode):
    assert done.returncode == 0, done.stderr
    assert _mode(home.data) == mode and "RAPTOR: " not in done.stderr


@pytest.mark.parametrize("mode", [0o750, 0o755, 0o775])
def test_only_the_raptor_folder_itself_changes(home, mode):
    others = [home.data.parent, home.data.parent.parent, home.data / "sessions.d",
              home.data / "build-ledger"]
    for folder in others:
        folder.mkdir(exist_ok=True)
        folder.chmod(0o775)
    record = home.data / "corpus-history.jsonl"
    record.touch()
    record.chmod(0o644)
    home.data.chmod(mode)
    done = home.run(_START)
    _assert_fixed(home, done)
    assert ("check them" in done.stderr) == bool(mode & 0o022)
    assert [_mode(folder) for folder in others] == [0o775] * 4 and _mode(record) == 0o644
    _assert_untouched(home, home.run(_START), 0o700)


def test_one_folder_left_alone_does_not_stop_the_other(home):
    home.make(0o2755)
    home.data.chmod(0o755)
    _assert_fixed(home, home.run(_START))
    assert home.mode() == 0o2755


def test_a_missing_folder_stays_missing(home):
    home.data.rmdir()
    done = home.run(_START)
    assert done.returncode == 0 and "RAPTOR: " not in done.stderr
    assert not home.data.exists()
    home.data.mkdir()
    home.data.chmod(0o755)
    _assert_fixed(home, home.run(_START))


@pytest.mark.parametrize("linked", ["raptor", "share"])
def test_a_symbolic_link_is_left_alone(home, linked):
    home.data.chmod(0o755)
    place = home.data if linked == "raptor" else home.data.parent
    real = place.with_name("real")
    place.rename(real)
    place.symlink_to(real)
    done = home.run(_START)
    assert done.returncode == 0 and "RAPTOR: " not in done.stderr
    assert stat.S_IMODE(home.data.stat().st_mode) == 0o755
    place.unlink()
    real.rename(place)
    _assert_fixed(home, home.run(_START))


def test_a_shared_folder_is_left_alone(home):
    home.data.chmod(0o2775)
    _assert_untouched(home, home.run(_START), 0o2775)
    home.data.chmod(0o775)
    _assert_fixed(home, home.run(_START))


def test_a_folder_of_another_owner_is_left_alone(home):
    home.data.chmod(0o755)
    other = "import os; uid = os.getuid() + 1; os.getuid = os.geteuid = lambda: uid; "
    _assert_untouched(home, home.python(other + _CALL), 0o755)
    _assert_fixed(home, home.python(_CALL))


def test_nothing_is_changed_while_xdg_data_home_is_set(home):
    home.data.chmod(0o755)
    done = home.run(_START, XDG_DATA_HOME=str(home.data.parent))
    _assert_untouched(home, done, 0o755)
    # The config folder's variable says nothing about this folder.
    _assert_fixed(home, home.run(_START, RAPTOR_CONFIG=str(home.path / "none.json")))


def test_a_failing_change_is_not_fatal_and_the_key_is_still_refused(home):
    home.data.chmod(0o755)
    failing = ("import errno, os\ndef fail(*_): raise OSError(errno.EROFS, 'read-only')\n"
               "original, os.fchmod = os.fchmod, fail\n" + _CALL
               + "\nos.fchmod = original\nfrom core.coverage import journal_mac\n"
               "journal_mac.key_usable()\n" + _LAUNCH + "launch()\n")
    done = home.python(failing)
    assert done.returncode == 0, done.stderr
    assert _mode(home.data) == 0o755 and _LINE not in done.stderr
    assert "refused" in done.stdout and f"Run: chmod 700 {home.data}" in done.stdout


class _ModelServer(BaseHTTPRequestHandler):
    """Lists one local model, so an audit finds one without a config."""

    def do_GET(self):
        body = b'{"models": [{"name": "dummy"}]}'
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.send_error(400)

    def log_message(self, *_):
        pass


@pytest.fixture
def model_server():
    with ThreadingHTTPServer(("127.0.0.1", 0), _ModelServer) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        yield f"http://127.0.0.1:{server.server_port}"
        server.shutdown()


@pytest.mark.wall_budget(90)  # Real commands, start to end.
@pytest.mark.parametrize("mode", [0o755, 0o775])
@pytest.mark.parametrize("config", [True, False], ids=["config", "no-config"])
@pytest.mark.parametrize("command", ["scan", "audit"])
def test_a_real_run_with_both_folders_open_starts(
        home, model_server, command, config, mode):
    home.env["OLLAMA_HOST"] = model_server
    home.make(mode)
    if not config:
        (home.folder / "models.json").unlink()
    home.data.chmod(mode)
    done = _real_run(home, command)
    _assert_fixed(home, done, command)
    assert home.mode() == 0o700 and done.stderr.count(_CONFIG_LINE) == 1
    assert "Run: chmod" not in done.stderr


@pytest.mark.parametrize("config", [True, False], ids=["config", "no-config"])
@pytest.mark.parametrize("command", ["scan", "audit"])
def test_a_real_run_with_a_shared_folder_is_still_refused(home, command, config):
    if config:
        home.make(0o700)
    home.data.chmod(0o1755)  # Refused like 0755, but looks shared on purpose.
    done = _real_run(home, command, session=True)
    assert done.returncode != 0 and _mode(home.data) == 0o1755
    assert "Run: chmod" in done.stderr and _LINE not in done.stderr
    home.data.chmod(0o755)
    _assert_fixed(home, home.run(_START))


@pytest.mark.parametrize("name", [".local", ".local/share"])
@pytest.mark.parametrize("command", ["scan", "codeql", "audit"])
def test_a_parent_that_others_can_write_is_named_and_left_alone(home, command, name):
    """Not RAPTOR's own folder: the user has to change it."""
    home.data.chmod(0o700)
    parent = home.path / name
    parent.chmod(0o775)
    done = _real_run(home, command)
    assert (f"{parent} is open to other users (mode 0775). "
            f"Run: chmod go-w {parent}") in done.stderr
    assert _mode(parent) == 0o775
