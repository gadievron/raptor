"""What a session may use comes from the start of its front end, not from files.

Every process here is real: a shell that carries a front end's name is started
outside the process tree of the tests.
"""

from __future__ import annotations

import json
import shlex
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from core.security import operator_folders as rules
from core.testing.stand_in_account import stand_in_interpreter
from core.testing.standalone_cli import standalone_cli_env

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPT = REPO_ROOT / "libexec" / "raptor-run-sandboxed"
FRONT_END = REPO_ROOT / "core" / "testing" / "front_end.py"

pytestmark = pytest.mark.linux_native


@pytest.fixture
def session(tmp_path):
    """Run a command in a session started with project/, beside a config."""
    for name in ("project", "other"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "file").write_text(name)
    with standalone_cli_env() as environment:
        home = Path(environment["HOME"])
        python = stand_in_interpreter(tmp_path / "python", home)
        environment.pop("RAPTOR_CONFIG", None)

        def run(*command, name="claude", folder=tmp_path / "project", prepare="true",
                env=None):
            return subprocess.run(
                [python, str(FRONT_END), "--name", name, "--folder",
                 str(folder), "--", "/bin/sh", "-c", f'{prepare}\n"$@"\ncode=$?\n'
                 "exit $code", "sh", *map(str, command)],
                cwd=REPO_ROOT, env=environment | {"PYTHON": str(python)} | (env or {}),
                capture_output=True, text=True,
                timeout=120, stdin=subprocess.DEVNULL, check=False)
        run.home, run.folder = home, tmp_path
        run.config = home / ".config" / "raptor" / "models.json"
        _write_config(run.config)
        yield run


def _write_config(path):
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    path.write_text('{"models": []}')
    path.chmod(0o600)


def _read(folder):
    """Read a file with the folder as working and as output folder."""
    return ("env", "-C", folder, "sh", "-c", 'exec "$PYTHON" "$@"', "sh", SCRIPT, "--output-dir", folder,
            "/bin/cat", folder / "file")


#: Sets the variables for the shell that runs it, as bin/raptor does.
START = (f"start=$(sed 's/.*) //' /proc/$$/stat | cut -d' ' -f20)\n"
         f"export {rules._START_VARIABLES[0]}=$$:$start:$(stat -Lc %d:%i $0):$0\n")


@pytest.mark.usefixtures("mount_view")
@pytest.mark.parametrize("name", ["claude", "codex"])
def test_only_the_start_folder_is_permitted(session, name):
    project, other = session.folder / "project", session.folder / "other"
    result = session(*_read(project), name=name)
    assert (result.returncode, result.stdout) == (0, "project"), result.stderr
    result = session(*_read(other), name=name)
    assert result.returncode == 1
    assert f"starting RAPTOR with it: bin/raptor {other}" in result.stderr


@pytest.mark.usefixtures("mount_view")
def test_changed_files_permit_nothing(session):
    """A session record, a project link and an approval file that name other/."""
    other, home = session.folder / "other", session.home
    data = home / ".local" / "share" / "raptor" / "sessions.d"
    link = home / ".raptor" / "projects"
    config = home / ".config" / "raptor"
    for folder in (data, link, config):
        folder.mkdir(parents=True, mode=0o700, exist_ok=True)
    project = link / "p.json"
    project.write_text(json.dumps({
        "version": 1, "name": "p", "target": str(other), "output_dir": str(other)}))
    (link / ".active").symlink_to("p.json")
    approved = config / "approved-folders.json"
    approved.write_text(json.dumps({"approved_folders": [str(other)]}))
    approved.chmod(0o600)
    # The record of the very front end, with the identity of its process.
    record = f"""
        front=$(ps -o ppid= -p $$ | tr -d ' ')
        start=$(sed 's/.*) //' /proc/$front/stat | cut -d' ' -f20)
        umask 077
        printf '%s\\n' v=2 project=p since=2020-01-01T00:00:00+00:00 \\
            starttime=$start boot_id=$(cat /proc/sys/kernel/random/boot_id) \\
            pidns=$(stat -Lc %i /proc/$front/ns/pid) token=abc seeded_by=claude \\
            operator_folder={other} \\
            operator_folder_id=$(stat -c %d:%i {other}) > {data}/$front
        export RAPTOR_SESSION_PID=$front RAPTOR_SESSION_TOKEN=abc
        test -s {data}/$front || exit 9"""
    result = session(*_read(other), prepare=record)
    assert result.returncode == 1, result.stderr
    assert "not a folder this session may use" in result.stderr
    result = session(*_read(session.folder / "project"), prepare=record)
    assert result.stdout == "project", result.stderr


def test_variables_of_the_command_permit_nothing(session):
    """Not even with the numbers of the real front end, or of the command."""
    other = session.folder / "other"
    front = START.replace("$$", "$front").replace("$0", str(other))
    for prepare in (START.replace("$0", str(other)),
                    "front=$(ps -o ppid= -p $$ | tr -d ' ')\n" + front):
        result = session(*_read(other), prepare=prepare
                         + f"export RAPTOR_OUT_DIR={other} RAPTOR_SESSION_TARGET={other}")
        assert result.returncode == 1
        assert "not a folder this session may use" in result.stderr


@pytest.mark.usefixtures("mount_view")
@pytest.mark.parametrize("name", ["claude", "codex"])
def test_a_front_end_started_inside_the_session(session, name):
    project, other = session.folder / "project", session.folder / "other"
    inner = session.folder / name
    inner.symlink_to("/bin/sh")
    below = (inner, "-c", '"$@"; code=$?; exit $code', "sh")
    # One that inherits the values changes nothing.
    assert session(*below, *_read(project)).stdout == "project"
    assert session(*below, *_read(other)).returncode == 1
    # With values made for itself, neither folder is certain.
    given = ("/bin/sh", "-c", START + 'exec "$@"', other)
    for folder in (project, other):
        result = session(*given, *below, *_read(folder))
        assert result.returncode == 1
        assert "started again inside this session" in result.stderr


def test_a_name_alone_permits_nothing(session):
    """A front end that bin/raptor did not start, with inherited values."""
    project = session.folder / "project"
    inner = session.folder / "claude"
    inner.symlink_to("/bin/sh")
    # The outer program has another name, so the inner one is outermost.
    result = session(inner, "-c", '"$@"; code=$?; exit $code', "sh", *_read(project),
                     name="other")
    assert result.returncode == 1
    assert "not a folder this session may use" in result.stderr


def test_a_front_end_that_has_ended_permits_nothing(session):
    """The command outlives the session and is then below no front end."""
    project, answer = session.folder / "project", session.folder / "answer"
    command = shlex.join(map(str, _read(project)))
    result = session(
        "/bin/sh", "-c", f"(trap '' HUP; sleep 3; {command} > {answer} 2>&1; "
        f"echo code $? >> {answer}) > /dev/null 2>&1 &")
    assert result.returncode == 0
    for _attempt in range(600):
        if answer.exists() and "code" in answer.read_text():
            break
        subprocess.run(["sleep", "0.1"], check=True)
    assert "code 1" in answer.read_text()
    assert "not a folder this session may use" in answer.read_text()


def test_a_replaced_start_folder_permits_nothing(session):
    project, other = session.folder / "project", session.folder / "other"
    result = session(*_read(project),
                     prepare=f"mv {project} {project}2; ln -s {other} {project}")
    assert result.returncode == 1
    assert "was replaced after RAPTOR was started" in result.stderr


@pytest.mark.usefixtures("mount_view")
@pytest.mark.parametrize("config", [True, False], ids=["config", "no-config"])
@pytest.mark.parametrize("name", ["claude", "codex", "terminal"])
def test_which_folders_a_command_may_name(session, name, config):
    """The rules apply beside a config. Without one there are none."""
    if not config:
        session.config.unlink()
    login = session.home / ".ssh"
    login.mkdir(mode=0o700)
    (login / "file").write_text("secret")
    for folder, works in ((session.folder / "other", not config or name == "terminal"),
                          (login, not config)):
        # As Codex, and any front end that bin/raptor did not start.
        result = session(*_read(folder), name=name, folder="")
        assert (result.returncode == 0) == works, (folder, result.stderr)
        assert result.stdout == ((folder / "file").read_text() if works else "")


@pytest.mark.fresh_process
@pytest.mark.parametrize("config", [True, False], ids=["config", "no-config"])
def test_the_rules_apply_beside_a_config_on_macos(tmp_path, monkeypatch, config):
    home, other = tmp_path / "home", tmp_path / "other"
    for folder in (home / ".ssh", other):
        folder.mkdir(parents=True)
    if config:
        _write_config(home / ".config" / "raptor" / "models.json")
    monkeypatch.setattr(rules, "sys", SimpleNamespace(platform="darwin"))
    monkeypatch.setattr(rules, "_account_home", lambda: str(home))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("RAPTOR_CONFIG", raising=False)
    monkeypatch.setattr(rules, "in_agent_session", lambda: True)
    assert rules.nothing_to_guard() is not config
    # The start of the front end is unknown, so a moved config is doubt.
    monkeypatch.setenv("RAPTOR_CONFIG", str(tmp_path / "models.json"))
    assert not rules.nothing_to_guard()
    with pytest.raises(rules.FolderRefused, match="on this system"):
        rules.authorize(other, "output folder")
    with pytest.raises(rules.FolderRefused, match="holds credentials"):
        rules.authorize(home / ".ssh", "output folder")


@pytest.mark.usefixtures("mount_view")
@pytest.mark.parametrize("hide", [
    "unset RAPTOR_CONFIG", "export RAPTOR_CONFIG=/nonexistent/models.json",
    "export RAPTOR_CONFIG= HOME=/nonexistent"])
def test_a_command_cannot_hide_the_config(session, hide):
    """Neither the default one nor one the front end was started with."""
    other, moved = session.folder / "other", session.folder / "moved" / "models.json"
    result = session(*_read(other), prepare=hide)
    assert result.returncode == 1, result.stdout
    session.config.unlink()
    _write_config(moved)
    result = session(*_read(other), prepare=hide, env={"RAPTOR_CONFIG": str(moved)})
    assert result.returncode == 1, result.stdout
    # Nor one that only another place than the front end's would show missing.
    moved.unlink()
    result = session(*_read(other), prepare=hide, env={"RAPTOR_CONFIG": str(moved)})
    assert result.returncode == 1, result.stdout
    result = session(*_read(other), env={"RAPTOR_CONFIG": str(moved)})
    assert result.stdout == "other", result.stderr


@pytest.mark.parametrize("config", [True, False], ids=["config", "no-config"])
def test_a_config_that_appears_before_the_launch_refuses(session, config):
    if not config:
        session.config.unlink()
    out = session.folder / "other"
    launch = ("import sys; sys.path.insert(0, sys.argv[1])\n"
              "from core.sandbox import run\n"
              "run(['/bin/touch', sys.argv[2] + '/ran'], target=sys.argv[2],"
              " output=sys.argv[2], restrict_reads=True, require_no_key=True)")
    result = session("sh", "-c", 'exec "$PYTHON" -c "$@"', "sh", launch, REPO_ROOT, out,
                     prepare="export _RAPTOR_TRUSTED=1")
    assert (out / "ran").exists() is not config, result.stderr
    assert ("appeared while this command" in result.stderr) is config
