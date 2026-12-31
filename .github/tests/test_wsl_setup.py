"""Exercise the WSL provisioning shell without creating users or installing packages."""

import inspect
import json
import os
from pathlib import Path
import subprocess
import sys
import textwrap

import pytest


_APT_UPDATE_COMMAND = [
    "apt-get", "-o", "Acquire::http::No-Cache=true",
    "-o", "APT::Update::Error-Mode=any", "update", "--quiet",
]



ROOT = Path(__file__).resolve().parents[2]

SCRIPT = ROOT / ".github/scripts/check_wsl_staleness.py"


def _apt_phase(command):
    if not command or command[0] != "apt-get":
        raise ValueError("expected an apt-get command")
    options = {"Acquire::http::No-Cache=true", "APT::Update::Error-Mode=any"}
    position = 1
    while position < len(command) and command[position] == "-o":
        if position + 1 >= len(command) or command[position + 1] not in options:
            raise ValueError("unsupported apt-get configuration option")
        position += 2
    if position >= len(command) or command[position] not in {"update", "install"}:
        raise ValueError("unsupported apt-get option or verb")
    return "apt-get:" + command[position]


def _provision(tmp_path, *, user="raptor", packages="python3 git", exists=False, failure=""):
    action = (Path(__file__).resolve().parents[2] / ".github/actions/wsl-setup/action.yml").read_text()
    step = action.split("    - name: Provision user and packages\n", 1)[1]
    script = textwrap.dedent(step.split("      run: |\n", 1)[1].split("    - name:", 1)[0])
    toolbin = tmp_path / "bin"
    toolbin.mkdir()
    calls = tmp_path / "calls.jsonl"
    stub = toolbin / "wsl.exe"
    stub.write_text(f"#!{sys.executable}\n" + inspect.getsource(_apt_phase) + "\n" + textwrap.dedent('''\
        import json, os, sys
        assert os.environ.get('MSYS_NO_PATHCONV') == '1'
        args = sys.argv[1:]
        assert args[:5] == ['-d', 'owned distro', '-u', 'root', '--exec'], args
        assert args[5] == '/usr/bin/env', args
        assert args[6] == 'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', args
        command = args[7:]
        if command[0] == 'DEBIAN_FRONTEND=noninteractive':
            command = command[1:]
        with open(os.environ['CALL_LOG'], 'a') as stream:
            stream.write(json.dumps(command) + '\\n')
        if command[0] == 'id':
            sys.exit(0 if os.environ['USER_EXISTS'] == '1' else 1)
        phase = _apt_phase(command) if command[0] == 'apt-get' else command[0]
        sys.exit(19 if phase == os.environ['FAIL_PHASE'] else 0)
        '''))
    stub.chmod(0o700)
    result = subprocess.run(
        ["/bin/bash", "-euo", "pipefail", "-c", script], cwd=tmp_path,
        env={"PATH": str(toolbin), "HOME": str(tmp_path), "CALL_LOG": str(calls),
             "DISTRO_NAME": "owned distro", "SHELL_USER": user,
             "ADDITIONAL_PACKAGES": packages, "USER_EXISTS": str(int(exists)),
             "FAIL_PHASE": failure},
        capture_output=True, text=True, timeout=10,
    )
    recorded = [json.loads(line) for line in calls.read_text().splitlines()] if calls.exists() else []
    return result, recorded


def test_new_user_and_packages_have_linux_administration_path(tmp_path):
    result, calls = _provision(tmp_path)
    assert result.returncode == 0, result.stderr
    assert calls == [
        ["id", "-u", "raptor"],
        ["useradd", "--create-home", "--shell", "/bin/bash", "raptor"],
        _APT_UPDATE_COMMAND,
        ["apt-get", "install", "--quiet", "--yes", "python3", "git"],
    ]


def test_existing_user_is_not_recreated(tmp_path):
    result, calls = _provision(tmp_path, exists=True)
    assert result.returncode == 0, result.stderr
    assert calls[0] == ["id", "-u", "raptor"]
    assert [call[0] for call in calls] == ["id", "apt-get", "apt-get"]


@pytest.mark.parametrize("user,packages,commands", [
    ("", "python3", ["apt-get", "apt-get"]),
    ("raptor", "", ["id", "useradd"]),
    ("", "", []),
])
def test_optional_inputs_only_run_requested_provisioning(tmp_path, user, packages, commands):
    result, calls = _provision(tmp_path, user=user, packages=packages)
    assert result.returncode == 0, result.stderr
    assert [call[0] for call in calls] == commands


@pytest.mark.parametrize("failure,last_command", [("useradd", "useradd"), ("apt-get:update", "apt-get")])
def test_provisioning_failure_stops_subsequent_commands(tmp_path, failure, last_command):
    result, calls = _provision(tmp_path, failure=failure)
    assert result.returncode == 19, result.stderr
    assert calls[-1][0] == last_command
    assert not any(call[:2] == ["apt-get", "install"] for call in calls)
    if failure == "apt-get:update":
        assert [call for call in calls if call[0] == "apt-get"] == [_APT_UPDATE_COMMAND] * 2


def write_stub_gh(tmp_path: Path, runs: list[dict], jobs_by_run: dict[str, list[dict]]) -> dict:
    stub_dir = tmp_path / "stub"
    stub_dir.mkdir()
    (stub_dir / "runs.json").write_text(json.dumps({"workflow_runs": runs}))
    for run_id, jobs in jobs_by_run.items():
        (stub_dir / f"jobs-{run_id}.json").write_text(json.dumps({"jobs": jobs}))
    gh = stub_dir / "gh"
    gh.write_text(
        "#!/bin/sh\nset -eu\ntest \"$1\" = api\ncase \"$2\" in\n"
        "  repos/o/r/actions/workflows/wsl.yml/runs*) cat \"$STUB_DIR/runs.json\" ;;\n"
        "  repos/o/r/actions/runs/*/jobs*)\n"
        "    id=${2#repos/o/r/actions/runs/}; id=${id%%/*}\n"
        "    cat \"$STUB_DIR/jobs-$id.json\" ;;\n"
        "  *) echo \"unexpected path: $2\" >&2; exit 42 ;;\n"
        "esac\n"
    )
    gh.chmod(0o755)
    return dict(
        os.environ,
        PATH=str(stub_dir) + os.pathsep + os.environ["PATH"],
        STUB_DIR=str(stub_dir),
        GITHUB_REPOSITORY="o/r",
        GITHUB_RUN_ID="999",
    )



def run_script(env: dict, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["python3", str(SCRIPT), "--marker-job", "report-unavailable", *args],
        env=env, capture_output=True, text=True,
    )



def marker(conclusion: str) -> list[dict]:
    return [{"name": "report-unavailable", "conclusion": conclusion}]



def test_below_threshold_is_green(tmp_path):
    runs = [{"id": 999}, {"id": 3}, {"id": 2}, {"id": 1}]
    env = write_stub_gh(tmp_path, runs, {
        "3": marker("success"), "2": marker("skipped"), "1": marker("success"),
    })
    result = run_script(env, "--threshold", "3")
    assert result.returncode == 0, result.stderr
    assert "2 consecutive" in result.stdout



def test_streak_at_threshold_alarms(tmp_path):
    runs = [{"id": 999}, {"id": 3}, {"id": 2}, {"id": 1}]
    env = write_stub_gh(tmp_path, runs, {
        "3": marker("success"), "2": marker("failure"), "1": marker("skipped"),
    })
    result = run_script(env, "--threshold", "3")
    assert result.returncode == 1
    assert "::error::" in result.stdout
    assert "3 consecutive" in result.stdout



def test_current_run_alone_meets_threshold_one(tmp_path):
    env = write_stub_gh(tmp_path, [{"id": 999}], {})
    result = run_script(env, "--threshold", "1")
    assert result.returncode == 1



def test_broken_history_lookup_fails_closed(tmp_path):
    stub_dir = tmp_path / "stub"
    stub_dir.mkdir()
    gh = stub_dir / "gh"
    gh.write_text("#!/bin/sh\nexit 7\n")
    gh.chmod(0o755)
    env = dict(os.environ, PATH=str(stub_dir) + os.pathsep + os.environ["PATH"],
               GITHUB_REPOSITORY="o/r", GITHUB_RUN_ID="999")
    result = run_script(env, "--threshold", "3")
    assert result.returncode == 2
    assert "could not inspect run history" in result.stdout



def test_wsl1_excludes_broken_uv_before_locked_sync():
    """uv 0.14.0 cannot rename cached wheels on WSL1."""
    import shlex

    import yaml
    from packaging.requirements import Requirement

    workflow = yaml.safe_load((ROOT / ".github/workflows/wsl.yml").read_text())
    steps = workflow["jobs"]["wsl1-capture"]["steps"]
    commands = [
        shlex.split(line, comments=True)
        for step in steps
        for line in step.get("run", "").replace("\\\n", "").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    install, = [
        cmd for cmd in commands
        if cmd[:4] == ["$HOME/uv/bin/python", "-m", "pip", "install"]
    ]
    requirement, = [Requirement(arg) for arg in install[4:] if not arg.startswith("-")]
    assert requirement.name.lower() == "uv"
    assert requirement.marker is None and requirement.url is None
    assert "0.14.0" not in requirement.specifier

    sync = commands.index(["$HOME/uv/bin/uv", "sync", "--locked", "--project", "$HOME/raptor"])
    verify = next(i for i, cmd in enumerate(commands)
                  if cmd[:2] == ["python", ".github/scripts/wsl_verify_live.py"])
    assert commands.index(install) < sync < verify
