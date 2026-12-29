"""A tool starts from every usual installation and sees only its own folders."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from core.sandbox.tool_folders import is_shared_folder, tool_folders
from core.testing.stand_in_account import stand_in_interpreter
from core.testing.standalone_cli import standalone_cli_env

REPO_ROOT = Path(__file__).resolve().parents[3]
PYTHON = f"python{sys.version_info[0]}.{sys.version_info[1]}"
SYSTEM_PYTHON = Path("/usr/bin") / PYTHON

#: Every place where RAPTOR starts a tool through this rule uses this runner.
LAUNCH = """
import sys
from pathlib import Path
from packages.hypothesis_validation.adapters.base import make_sandbox_runner
run = make_sandbox_runner(target=Path(sys.argv[1]))
result = run([sys.argv[2]], capture_output=True, text=True, timeout=60)
sys.stdout.write(result.stdout)
sys.stderr.write(result.stderr)
sys.exit(result.returncode)
"""
PRIVATE = (".ssh/id", ".config/raptor/models.json", ".local/share/raptor/note",
           ".local/share/other/note", ".local/lib/other/note")


def _program(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(0o755)
    return path


def _link(path: Path, target: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.symlink_to(target)
    return path


def _shell_tool(path: Path, home: Path) -> Path:
    """A distribution: the program needs the file beside it."""
    _program(path.parent / "support.sh", "echo started\n")
    reads = "".join(f'cat "{home / name}" 2>/dev/null\n' for name in PRIVATE)
    return _program(path, '#!/bin/sh\n. "$(dirname "$(readlink -f "$0")")/support.sh"\n'
                          f"{reads}exit 0\n")


def _python_tool(path: Path, interpreter: Path, packages: Path, home: Path) -> Path:
    """An entry point: the program needs its installed package."""
    packages.mkdir(parents=True, exist_ok=True)
    (packages / "installed_tool.py").write_text(
        "def main(private):\n    print('started')\n    for name in private:\n"
        "        try:\n            print(open(name).read())\n        except OSError:\n"
        "            pass\n")
    names = [str(home / name) for name in PRIVATE]
    return _program(path, f"#!{interpreter}\nimport installed_tool\n"
                          f"installed_tool.main({names!r})\n")


def _environment(prefix: Path) -> tuple[Path, Path]:
    _link(prefix / "bin/python3", SYSTEM_PYTHON)
    (prefix / "pyvenv.cfg").write_text(
        f"home = /usr/bin\nversion = {sys.version_info[0]}.{sys.version_info[1]}.0\n")
    return prefix / "bin/python3", prefix / "lib" / PYTHON / "site-packages"


def _home_is_an_environment(home, _disk):
    return _python_tool(home / "bin/tool", *_environment(home), home)


def _link_to_a_distribution(home, _disk):
    tool = _shell_tool(home / ".local/tool/tool", home)
    return _link(home / ".local/bin/tool", tool)


def _pipx(home, _disk):
    prefix = home / ".local/share/pipx/venvs/tool"
    tool = _python_tool(prefix / "bin/tool", *_environment(prefix), home)
    return _link(home / ".local/bin/tool", tool)


def _other_disk(home, disk):
    return _link(home / "bin/tool", _shell_tool(disk / "tool/bin/tool", home))


def _pip_user(home, _disk):
    return _python_tool(home / ".local/bin/tool", SYSTEM_PYTHON,
                        home / ".local/lib" / PYTHON / "site-packages", home)


def _opam(home, _disk):
    return _shell_tool(home / ".opam/default/bin/tool", home)


LAYOUTS = [_home_is_an_environment, _link_to_a_distribution, _pipx, _other_disk,
           _pip_user, _opam]


@pytest.mark.linux_native
@pytest.mark.parametrize("config", [False, True], ids=["no-config", "config"])
@pytest.mark.parametrize("layout", LAYOUTS, ids=lambda item: item.__name__.strip("_"))
def test_tool_starts_and_reads_nothing_private(tmp_path, layout, config):
    if not SYSTEM_PYTHON.is_file():
        pytest.skip("the system has no such Python")
    code = tmp_path / "code"
    code.mkdir()
    with standalone_cli_env() as environment:
        home = Path(environment["HOME"])
        tool = layout(home, tmp_path / "disk")
        for name in PRIVATE:
            note = home / name
            if name.endswith("models.json") and not config:
                continue
            note.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            note.write_text('{"models": []}' if name.endswith(".json") else "PRIVATE")
            note.chmod(0o600)
        environment.pop("RAPTOR_CONFIG", None)
        python = stand_in_interpreter(tmp_path / "python", home)
        result = subprocess.run(
            [python, "-c", LAUNCH, code, tool], cwd=REPO_ROOT, check=False,
            env=environment | {"PYTHONPATH": str(REPO_ROOT)}, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=120)
    assert (result.returncode, result.stdout.split()) == (0, ["started"]), result.stderr


@pytest.fixture
def home(tmp_path, monkeypatch):
    folder = tmp_path / "home"
    folder.mkdir()
    monkeypatch.setenv("HOME", str(folder))
    for name in ("XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"):
        monkeypatch.delenv(name, raising=False)
    return folder


@pytest.mark.parametrize("name", [
    ".", "..", ".local", ".local/lib", ".local/share", ".config", ".cargo"])
def test_shared_folders(home, name):
    (home / name).mkdir(parents=True, exist_ok=True)
    assert is_shared_folder(home / name)
    link = _link(home.parent / "elsewhere", (home / name).resolve())
    assert is_shared_folder(link)


@pytest.mark.parametrize("name", ["bin", ".local/bin", ".local/codeql", ".opam/default"])
def test_folders_of_a_tool(home, name):
    assert not is_shared_folder(home / name)


def test_a_moved_data_folder_is_shared(home, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(home / "data/all"))
    assert is_shared_folder(home / "data/all") and is_shared_folder(home / "data")
    assert not is_shared_folder(home / "data/all/tool")


def test_a_tool_directly_in_the_home_grants_only_its_file(home):
    tool = _program(home / "tool", "#!/bin/sh\n")
    assert tool_folders(str(tool)) == [str(tool)]


def test_support_folders_in_a_shared_prefix_are_those_of_the_tool(home):
    tool = _program(home / ".local/bin/spatch", "")
    for name in ("lib/coccinelle", "lib/other", "share/spatch", "share/other"):
        (home / ".local" / name).mkdir(parents=True)
    assert [str(path) for path in tool_folders(str(tool))] == [
        str(home / ".local" / name) for name in ("bin", "lib/coccinelle", "share/spatch")]


@pytest.mark.parametrize("place", ["coccinelle", "ghidra", "joern", "dark_verify", "own_folder"])
def test_launchers_never_grant_a_shared_folder(home, monkeypatch, place):
    (home / ".local/lib").mkdir(parents=True)
    (home / ".local/share").mkdir()
    programs = [_program(home / folder / "tool", "#!/bin/sh\n")
                for folder in ("", "bin", ".local/bin", "support", ".local/support")]
    for program in map(str, programs):
        if place == "coccinelle":
            from packages.coccinelle.runner import _spatch_tool_paths
            granted = _spatch_tool_paths(program)
        elif place == "ghidra":
            from packages.ghidra.headless import _install_read_paths
            granted = _install_read_paths(program)
        elif place == "joern":
            from packages.joern.prereqs import _joern_declared_root
            granted = [_joern_declared_root(program)]
        elif place == "dark_verify":
            from core.audit.dark_verify._execute import _toolchain_read_paths
            granted = _toolchain_read_paths(program)
        else:
            from core.sandbox.tool_folders import own_folder
            granted = [own_folder(program)]
        assert not [path for path in granted if path and is_shared_folder(path)], program
