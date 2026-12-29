"""What raptor-run-sandboxed and raptor-sandbox-observe let a program read."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from core.sandbox import confined_command
from core.sandbox.confined_command import ReadLimits
from core.security import operator_folders
from core.security.operator_folders import FolderRefused, authorize


@pytest.fixture
def place(tmp_path, monkeypatch):
    home = tmp_path / "home"
    for name in ("project", "other", ".claude", "tools/bin"):
        (home / name).mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    for name in ("RAPTOR_REGISTRY_HOME", "XDG_DATA_HOME", "XDG_CONFIG_HOME",
                 "RAPTOR_CONFIG"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(operator_folders, "in_agent_session", lambda: True)
    record: dict[str, str] = {}
    monkeypatch.setattr(operator_folders, "_start_values", lambda: record)
    (tmp_path / "run").mkdir()
    return tmp_path, home, record


def _limits(place, *command, asked=False):
    run = authorize(place[0] / "run", "output folder", asked=True)
    try:
        limits = ReadLimits(command, [run], asked=asked)
        try:
            options = limits.options()
        finally:
            limits.close()
    finally:
        run.close()
    assert options["restrict_reads"] is True
    return limits, {*options["readable_paths"], *map(os.fspath, options["tool_paths"])}


def _started(record: dict, folder: str | Path) -> None:
    info = os.stat(folder)
    record[operator_folders._START_VARIABLES[0]] = (
        f"{info.st_dev}:{info.st_ino}:{folder}")


def _tool(folder: Path, name: str, text: str = "#!/bin/sh\n") -> Path:
    path = folder / name
    path.write_text(text)
    path.chmod(0o755)
    return path


def test_the_folder_raptor_was_started_with_is_readable(place):
    _tmp, home, record = place
    project = str(home / "project")
    assert project not in _limits(place, "true")[1]
    _started(record, project)
    readable = _limits(place, "true")[1]
    assert project in readable
    assert not any(str(home / name) in readable for name in ("", "other", ".claude"))


def test_a_protected_start_folder_is_not_readable(place):
    _tmp, home, record = place
    for folder in (home, home / ".claude"):
        _started(record, str(folder))
        assert str(folder) not in _limits(place, "true")[1]


def test_arguments_never_add_a_folder(place):
    _tmp, home, _record = place
    other = str(home / "other" / "file")
    limits, readable = _limits(place, "cat", other, f"CC={other}", f"-I{other}")
    assert not any(path.startswith(str(home)) for path in readable)
    assert "cannot read here" in limits.advice()[0]
    assert "bin/raptor" in limits.advice()[0]


def test_advice_does_not_suggest_permitting_a_protected_place(place):
    _tmp, home, _record = place
    advice = _limits(place, "cat", str(home / ".claude" / "file"))[0].advice()[0]
    assert "never available" in advice
    assert "bin/raptor" not in advice


def test_a_program_named_by_path_needs_permission(place):
    _tmp, home, record = place
    program = str(_tool(home / "project", "poc"))
    with pytest.raises(FolderRefused, match="not a folder this session may use"):
        _limits(place, program)
    assert str(home / "project") in _limits(place, program, asked=True)[1]
    _started(record, str(home / "project"))
    assert str(home / "project") in _limits(place, program)[1]
    with pytest.raises(FolderRefused, match="inside"):
        _limits(place, str(_tool(home / ".claude", "tool")), asked=True)


@pytest.mark.parametrize("folder", [".", ".local"])
def test_a_program_directly_in_a_shared_folder_never_opens_it(place, monkeypatch, folder):
    _tmp, home, _record = place
    (home / folder).mkdir(exist_ok=True)
    tool = _tool(home / folder, "mytool")
    monkeypatch.setattr(confined_command, "operator_path", lambda: os.environ["PATH"])
    monkeypatch.setenv("PATH", f"{home / folder}:/usr/bin:/bin")
    if confined_command._HAVE_O_PATH:
        with pytest.raises(FolderRefused, match="folder of its own"):
            _limits(place, "mytool")
        return
    # Without the right to start one single file, as on a Mac, it may be read.
    readable = _limits(place, "mytool")[1]
    assert str(tool) in readable
    assert not any(tool.is_relative_to(path) for path in readable - {str(tool)})


def test_only_an_administrators_installation_is_taken_whole(place, monkeypatch):
    _tmp, home, _record = place
    bin_folder = home / "tools" / "bin"
    _tool(bin_folder, "mycc")
    # RAPTOR was started with the PATH that the command has.
    monkeypatch.setattr(confined_command, "operator_path", lambda: os.environ["PATH"])
    monkeypatch.setenv("PATH", f"{bin_folder}:/usr/bin:/bin")
    limits, readable = _limits(place, "mycc")
    assert str(bin_folder) in readable
    assert str(home / "tools") not in readable
    assert "installed outside the system folders" in limits.advice()[0]
    # A build that finds the compiler itself is told as well.
    assert "cannot start it" in _limits(place, "make", "CC=mycc")[0].advice()[0]
    monkeypatch.setattr(confined_command, "_administrator_only", lambda _folder: True)
    for command in (("mycc",), ("make", "CC=mycc"), (str(bin_folder / "mycc"),)):
        limits, readable = _limits(place, *command)
        assert str(home / "tools") in readable
        assert limits.advice() == []
    # A path in the command proves nothing about who installed it.
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    with pytest.raises(FolderRefused):
        _limits(place, str(bin_folder / "mycc"))


def test_a_folder_others_can_change_is_no_administrators(tmp_path):
    assert confined_command._administrator_only("/usr/bin") is (os.stat("/").st_uid == 0)
    assert not confined_command._administrator_only(str(tmp_path))
    assert not confined_command._administrator_only("/tmp")


def test_a_script_for_a_hidden_interpreter_is_explained(place):
    tmp, home, _record = place
    hidden = _tool(home / "tools" / "bin", "python3")
    script = _tool(tmp / "run", "script", f"#!{hidden}\n")
    assert "is a script for" in _limits(place, str(script))[0].advice()[0]
    system = _tool(tmp / "run", "system", "#!/bin/sh\n")
    assert _limits(place, str(system))[0].advice() == []


def test_an_environment_in_a_readable_folder_adds_only_its_programs(place):
    """They stay on PATH; the rest of it is readable already."""
    tmp, _home, _record = place
    environment = tmp / "run" / "venv"
    (environment / "bin").mkdir(parents=True)
    (environment / "lib" / "python3.12").mkdir(parents=True)
    (environment / "lib64").symlink_to("lib")
    (environment / "pyvenv.cfg").write_text("version = 3.12.1\n")
    (environment / "bin" / "python3").symlink_to("/usr/bin/python3")
    program = _tool(environment / "bin", "tool", f"#!{environment}/bin/python3\n")
    readable = _limits(place, str(program))[1]
    assert {path for path in readable if path.startswith(str(environment))} == {
        str(environment / "bin")}


def _python_environment(folder: Path, base: Path) -> Path:
    """An environment, and the installation in *base* that it is based on."""
    for prefix in (folder, base):
        (prefix / "bin").mkdir(parents=True)
        (prefix / "lib" / "python3.12").mkdir(parents=True)
    (base / "lib" / "python3.12" / "os.py").write_text("")
    (base / "lib" / "libpython3.12.so.1.0").write_text("")
    _tool(base / "bin", "python3.12")
    (folder / "pyvenv.cfg").write_text("version = 3.12.1\n")
    (folder / "lib64").symlink_to("lib")
    (folder / "bin" / "python3").symlink_to(base / "bin" / "python3.12")
    return _tool(folder / "bin", "tool", f"#!{folder}/bin/python3\n")


@pytest.mark.parametrize("where", ["run", "home/tools"])
@pytest.mark.parametrize("by", ["name", "path"])
def test_every_tool_grant_has_the_identity_that_was_checked(
        place, monkeypatch, where, by):
    from core.sandbox.work_dir import verified_subdir_identity
    tmp, home, _record = place
    folder = tmp / where / "venv"
    program = _python_environment(folder, home / "base")
    path = f"{folder / 'bin'}:/usr/bin:/bin"
    monkeypatch.setattr(confined_command, "operator_path", lambda: path)
    monkeypatch.setenv("PATH", path)
    run = authorize(tmp / "run", "output folder", asked=True)
    limits = ReadLimits(["tool" if by == "name" else str(program)], [run])
    try:
        granted = [os.fspath(path) for path in limits.options()["tool_paths"]]
        assert str(home / "base" / "lib" / "libpython3.12.so.1.0") in granted
        assert str(folder / "bin") in granted
        for item in granted:
            info = os.stat(item, follow_symlinks=False)
            assert verified_subdir_identity(item) == (item, info.st_dev, info.st_ino)
    finally:
        limits.close()
        run.close()


@pytest.mark.linux_native
@pytest.mark.parametrize("name", [
    "run/venv/bin", "home/base/bin", "home/base/lib/python3.12",
    "home/base/lib/libpython3.12.so.1.0"])
def test_a_tool_replaced_before_the_launch_is_refused(place, name):
    from core.sandbox import SandboxSetupError
    from core.sandbox import run as sandbox_run
    tmp, home, _record = place
    program = _python_environment(tmp / "run" / "venv", home / "base")
    wanted = home / "other" / "text"
    wanted.write_text("other text")
    run = authorize(tmp / "run", "output folder", asked=True)
    limits = ReadLimits([str(program)], [run])
    try:
        changed = tmp / name
        changed.rename(home / "moved")
        changed.symlink_to(wanted if name.endswith(".0") else wanted.parent)
        with pytest.raises((SandboxSetupError, OSError)):
            sandbox_run(["/bin/cat", str(wanted)], target=run.path, output=run.path,
                        capture_output=True, text=True, timeout=60,
                        **limits.options(), **limits.call_options())
    finally:
        limits.close()
        run.close()


@pytest.mark.parametrize("below_home", [True, False])
def test_a_program_that_was_left_out_of_path(place, monkeypatch, below_home):
    """Only its own folder comes back, and only for the program itself."""
    _tmp, home, _record = place
    folder, other = home / "app" / "bin", home / "app" / "other"
    monkeypatch.setattr(confined_command, "_below_home", lambda _folder: below_home)
    for made in (folder, other):
        made.mkdir(parents=True)
    program = str(_tool(folder, "mine"))
    _tool(folder, "sh")
    find = confined_command.AskedProgram.find
    monkeypatch.setattr(confined_command, "program_path", lambda: f"{folder}/:{other}:/usr/bin:/bin")
    path = f"{folder}:/usr/bin:/bin"
    for name in ("mine", program):
        found = find([name, "word"])
        assert (found.command, found.selected, found.path) == ([program, "word"], program, path)
        assert found.call_options() == {"child_path": path}
    assert find(["sh"]).command == [str(folder / "sh")]
    assert find(["true"]) == confined_command.AskedProgram(["true"], "/usr/bin/true", False, None)
    assert find(["absent"]).command == ["absent"]
    if below_home:
        for name in ("mine", "sh"):
            with pytest.raises(confined_command.OnlyByPath, match="Name it by its path"):
                find([name]).without_limits()
        assert find([program]).without_limits().command == [program]
        # The same file as the system's: nothing else would run.
        (folder / "env").symlink_to("/usr/bin/env")
        same = find(["env", "x"]).without_limits()
        assert (same.command, same.path) == (["env", "x"], None)
    else:
        assert find(["mine"]).without_limits().command == [program]
    assert os.environ["PATH"] == "/usr/bin:/bin"
