"""Programs of the scanned project, asked for by the user.

RAPTOR takes the project's tool folders off PATH and never uses what is in
them. The two sandbox commands still run such a program for the user, in the
sandbox. The session here is a real one: bin/raptor starts a stand-in for
Claude Code, which runs the commands.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

from core.testing.stand_in_account import stand_in_interpreter
from core.testing.standalone_cli import standalone_cli_env

REPO_ROOT = Path(__file__).resolve().parents[3]
FRONT_END = REPO_ROOT / "core" / "testing" / "front_end.py"
#: Programs that bin/raptor and the sandbox use themselves.
OWN_TOOLS = ("awk", "date", "dirname", "flock", "git", "gcc", "ldd", "mount", "openssl", "prlimit", "setpriv",
             "stat", "strace", "tr", "uname", "unshare", "which")
#: Runs each command, and writes down how it ended.
DRIVER = """import json, subprocess, sys
done = []
for command in json.load(open(sys.argv[1])):
    result = subprocess.run(command, capture_output=True, text=True, stdin=subprocess.DEVNULL)
    done.append([result.returncode, result.stdout, result.stderr])
json.dump(done, open(sys.argv[2], "w"))
"""

pytestmark = [pytest.mark.linux_native, pytest.mark.wall_budget(150)]


def _script(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(0o755)


@pytest.fixture
def lab(tmp_path):
    """~/venv, ~/work/.venv and ~/work/project/.venv, all active."""
    with standalone_cli_env() as environment:
        home = Path(environment["HOME"])
        project = home / "work" / "project"
        (project / "out").mkdir(parents=True)
        (project / "package.json").write_text("{}")
        python = stand_in_interpreter(tmp_path / "python", home)
        own = {"home": home / "venv", "beside": home / "work" / ".venv", "project": project / ".venv"}
        for name, folder in own.items():
            stand_in_interpreter(folder, home)
            (next(folder.glob("lib/python*/site-packages")) / f"in_{name}.py").write_text(f"print('{name} ran')\n")
            _script(folder / "bin" / name, f"#!{folder}/bin/python3\nimport json, in_{name}\n")
            _script(folder / "bin" / f"{name}-env", f"#!/usr/bin/env python3\nimport json, in_{name}\n")
        for name in OWN_TOOLS:
            for folder in (own["beside"], own["project"]):
                _script(folder / "bin" / name, f'#!/bin/sh\necho "{name} $*" >> {tmp_path}/ran\n')
        for name in ("RAPTOR_CONFIG", "CLAUDECODE", "RAPTOR_CALLER_DIR", "RAPTOR_SESSION_TARGET"):
            environment.pop(name, None)
        (tmp_path / "driver.py").write_text(DRIVER)

        def run(where, commands, *, script="raptor-run-sandboxed", active=("project", "beside", "home")):
            """Run the commands in one session or terminal; return how they ended."""
            options = (["--output-dir", str(project / "out")] if script == "raptor-run-sandboxed"
                       else ["--out", str(project / "out" / "observed"), "--"])
            (tmp_path / "commands").write_text(json.dumps([
                [*command.get("before", ()), str(python), str(REPO_ROOT / "libexec" / script), *options, *command["run"]]
                for command in commands]))
            answer = tmp_path / "answer"
            answer.unlink(missing_ok=True)
            drive = ["/usr/bin/python3", str(tmp_path / "driver.py"), str(tmp_path / "commands"), str(answer)]
            _script(tmp_path / "claude" / "claude", "#!/bin/sh\n" + " ".join(drive) + "\n:\n")
            path = [*(str(own[name] / "bin") for name in active), str(tmp_path / "claude"), str(python.parent),
                    "/usr/bin", "/bin"]
            done = subprocess.run(
                [python, str(FRONT_END), "--name", "terminal", "--",
                 *(["/bin/bash", str(REPO_ROOT / "bin" / "raptor")] if where == "session" else drive)],
                cwd=project, env=environment | {"PATH": os.pathsep.join(path), "_RAPTOR_TRUSTED": "1", "TERM": "dumb"},
                capture_output=True, text=True, timeout=140, stdin=subprocess.DEVNULL, check=False)
            assert answer.exists(), done.stderr[-3000:]
            assert not (tmp_path / "ran").exists(), (tmp_path / "ran").read_text()
            return [subprocess.CompletedProcess(command["run"], *result)
                    for command, result in zip(commands, json.loads(answer.read_text()), strict=True)]
        run.home, run.own = home, own
        yield run


def _config(home):
    config = home / ".config" / "raptor" / "models.json"
    config.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    config.write_text('{"models": []}')
    config.chmod(0o600)


@pytest.mark.usefixtures("mount_view")
@pytest.mark.parametrize("where", ["session", "terminal"])
def test_beside_a_config_the_user_may_name_them(lab, where):
    """The program is found by name and by path, with the Python beside it."""
    _config(lab.home)
    names = ("home", "beside", "project", "beside-env", "project-env")
    folders = {name: lab.own[name.removesuffix("-env")] / "bin" for name in names}
    commands = [{"run": [word]} for name in names for word in (name, str(folders[name] / name))]
    commands.append({"run": ["python3", "-c", "import in_project"]})
    for command, result in zip(commands, lab(where, commands), strict=True):
        name = Path(command["run"][0]).name.removesuffix("-env").replace("python3", "project")
        assert (result.returncode, result.stdout) == (0, f"{name} ran\n"), (command, result.stderr)


@pytest.mark.parametrize("where", ["session", "terminal"])
@pytest.mark.parametrize("script", ["raptor-run-sandboxed", "raptor-sandbox-observe"])
def test_without_a_config_only_the_path_works(lab, where, script):
    results = lab(where, [{"run": [word]} for name in ("beside", "project")
                          for word in (name, str(lab.own[name] / "bin" / name))], script=script)
    for name, by_name, by_path in zip(("beside", "project"), results[::2], results[1::2], strict=True):
        assert by_path.returncode == 0 and f"{name} ran\n" in by_path.stdout, by_path.stderr
        assert by_name.returncode == 3 and "ran" not in by_name.stdout
        assert "a tool of the scanned project" in by_name.stderr
        assert f"Name it by its path: {lab.own[name]}/bin/{name}" in by_name.stderr


def test_a_command_cannot_say_which_path_raptor_was_started_with(lab):
    """Not in a variable, nor through a front end that it starts itself."""
    _config(lab.home)
    folder = lab.own["beside"] / "bin"
    front = lab.home / "claude"
    front.symlink_to("/bin/sh")
    # With the numbers of the real front end, of the command, and of an inner front end.
    given = 'n() { echo "$1:$(sed "s/.*) //" /proc/$1/stat | cut -d" " -f20):"; }\n'
    outer = ("/bin/sh", "-c", given + 'driver=$PPID; claude=$(ps -o ppid= -p $driver | tr -d " ")\n'
             f'_RAPTOR_START_PATH="$(n $claude){folder}:/usr/bin" PATH="{folder}:$PATH" exec "$@"', "sh")
    own = ("/bin/sh", "-c", given + f'_RAPTOR_START_PATH="$(n $$){folder}:/usr/bin" PATH="{folder}:$PATH" exec "$@"', "sh")
    inner = (*own, str(front), "-c", '"$@"; code=$?; exit $code', "sh")
    commands = [{"before": before, "run": [word]} for before in (outer, own, inner)
                for word in ("beside", str(folder / "beside"))]
    for result in lab("session", commands, active=("home",)):
        assert result.returncode != 0 and not result.stdout, result
        assert "activate it and start RAPTOR again" in result.stderr
