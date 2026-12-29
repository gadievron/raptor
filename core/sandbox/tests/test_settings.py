"""Settings bound to the command reach a child that ``env=`` cannot reach."""

import subprocess
import sys

import pytest

from core.sandbox.settings import bind_settings, without_start_error
from core.sandbox.tests.capability import requires_landlock, requires_mount, requires_userns
from core.testing.bound_settings import split_settings
from core.testing.config_pair import reports_with_and_without_config

_WORKER = r'''
import json, os, sys
from pathlib import Path
from core.config import RaptorConfig
from core.sandbox import run
from core.sandbox.settings import bind_settings

folder = sys.argv[1]
tool = Path(folder, "tool=1")
tool.write_text('#!/bin/sh\nprintf "%s|%s|%s" "${OWNED_TOOL_HOME-dropped}" "${OWNED_OTHER-dropped}" "$1"\n')
tool.chmod(0o755)
env = {**RaptorConfig.get_safe_env(), "OWNED_TOOL_HOME": "a b;$(id)", "OWNED_OTHER": "unlisted"}
command = [str(tool), "--"]
report = [run(each, target=folder, output=folder, restrict_reads=True, block_network=True,
              env=env, env_caller_filtered=True, capture_output=True, text=True, timeout=60).stdout
          for each in (command, bind_settings(command, env, ["OWNED_TOOL_HOME", "OWNED_ABSENT"]))]
print(json.dumps(report))
'''


@requires_landlock
@requires_userns
@requires_mount
@pytest.mark.skipif(sys.platform != "linux", reason="Linux sandbox lane")
def test_only_a_bound_setting_reaches_the_child_beside_a_config(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    beside, without = reports_with_and_without_config(_WORKER, tmp_path, str(work))
    assert without == ["a b;$(id)|unlisted|--"] * 2
    assert beside == ["dropped|dropped|--", "a b;$(id)|dropped|--"]


def test_only_listed_names_are_bound():
    command = bind_settings(["/bin/tool", "x"], {"HOME_OF_TOOL": "1", "SECRET": "2"},
                            ["HOME_OF_TOOL", "ABSENT"])
    assert split_settings(command) == ({"HOME_OF_TOOL": "1"}, ["/bin/tool", "x"])
    assert not any("SECRET" in word for word in command)


def test_nothing_to_bind_leaves_the_command_alone():
    assert bind_settings(["tool", "x"], {"A": "1"}, ["B"]) == ["tool", "x"]


def test_links_are_followed_only_on_request(tmp_path):
    real = tmp_path / "install" / "tool"
    real.parent.mkdir()
    real.write_text("")
    (tmp_path / "current").symlink_to(real.parent)
    link = tmp_path / "tool"
    link.symlink_to(tmp_path / "current" / "tool")
    named = [split_settings(bind_settings([str(link)], {"A": "1"}, ["A"], follow_links=follow))[1]
             for follow in (False, True)]
    assert named == [[str(link)], [str(real.resolve())]]


def test_a_bare_name_is_found_on_the_given_path(tmp_path):
    real = tmp_path / "install" / "tool"
    real.parent.mkdir()
    real.write_text("")
    real.chmod(0o755)
    folder = tmp_path / "bin"
    folder.mkdir()
    (folder / "tool").symlink_to(real)
    command = bind_settings(["tool"], {"A": "1", "PATH": str(folder)}, ["A"], follow_links=True)
    assert split_settings(command)[1] == [str(real.resolve())]


@pytest.mark.parametrize("name", [
    "LD_PRELOAD", "ld_library_path", "DYLD_INSERT_LIBRARIES", "HTTPS_PROXY", "no_proxy",
    "NPM_TOKEN", "MAVEN_PASSWORD", "ANTHROPIC_API_KEY", "A=B", "--", "",
])
def test_names_that_must_not_stand_in_a_command_are_refused(name):
    for environment in ({name: "owned"}, {}):
        with pytest.raises(ValueError, match="must not be bound"):
            bind_settings(["tool"], environment, [name])


@pytest.mark.parametrize("kind", ["missing", "not-executable"])
def test_only_the_start_message_of_the_shell_is_removed(tmp_path, kind):
    program = tmp_path / "tool=1"
    if kind != "missing":
        program.write_text("")
        program.chmod(0o644)
    command = bind_settings([str(program)], {"A": "1"}, ["A"])
    done = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                          timeout=30)
    assert done.returncode in ((126, 127) if kind == "missing" else (126,))
    assert done.stderr and without_start_error(command, done.stderr) == ""
    own = "sh: 1: exec: /other: not found\ntool: failed\n"
    assert without_start_error(command, done.stderr + own) == own
    assert without_start_error([str(program)], done.stderr) == done.stderr


def test_both_start_messages_of_an_old_bash_are_removed():
    """The shell of macOS reports a missing program twice, with exit code 126."""
    command = bind_settings(["/opt/tool"], {"A": "1"}, ["A"])
    message = ("sh: /opt/tool: No such file or directory\n"
               "sh: line 0: exec: /opt/tool: cannot execute: No such file or directory\n")
    assert without_start_error(command, message) == ""
