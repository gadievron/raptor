"""Exercise the WSL provisioning shell without creating users or installing packages."""

import inspect
import json
from pathlib import Path
import subprocess
import sys
import textwrap

import pytest


_APT_UPDATE_COMMAND = [
    "apt-get", "-o", "Acquire::http::No-Cache=true",
    "-o", "APT::Update::Error-Mode=any", "update", "--quiet",
]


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


@pytest.mark.parametrize("command,expected", [
    (["apt-get", "update", "--quiet"], "apt-get:update"),
    (_APT_UPDATE_COMMAND, "apt-get:update"),
    (["apt-get", "install", "--quiet", "--yes", "python3"], "apt-get:install"),
])
def test_stub_apt_phase_recognizes_supported_options(command, expected):
    assert _apt_phase(command) == expected


@pytest.mark.parametrize("command", [
    ["apt-get", "-o"],
    ["apt-get", "-o", "Acquire::http::No-Cache=false", "update"],
    ["apt-get", "-o", "APT::Update::Error-Mode=none", "update"],
    ["apt-get", "-o", "Unknown=true", "update"],
    ["apt-get", "--unknown", "update"],
    ["apt-get", "-o", "Acquire::http::No-Cache=true"],
    ["apt-get", "upgrade"],
])
def test_stub_apt_phase_refuses_unknown_options_and_missing_verbs(command):
    with pytest.raises(ValueError):
        _apt_phase(command)
