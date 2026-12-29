"""A tool starts from every usual installation and sees only its own folders."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from core.sandbox._pathpin import _HAVE_O_PATH, ExecutableFile
from core.sandbox.errors import SandboxSetupError
from core.sandbox.python_paths import python_runtime_tool_paths
from core.sandbox.tool_folders import (
    file_folder,
    holds_other_files,
    input_grant,
    is_protected,
    is_shared_folder,
    tool_folders,
)
from core.testing.stand_in_account import stand_in_interpreter
from core.testing.standalone_cli import standalone_cli_env

REPO_ROOT = Path(__file__).resolve().parents[3]
PYTHON = f"python{sys.version_info[0]}.{sys.version_info[1]}"
SYSTEM_PYTHON = Path("/usr/bin") / PYTHON
#: For a test that needs the file but does not start it; a Mac has no such one.
SOME_PYTHON = SYSTEM_PYTHON if SYSTEM_PYTHON.is_file() else Path(os.path.realpath(sys.executable))

#: Needs modules of the real platform, so not for a test that emulates another.
NATIVE = (pytest.mark.darwin_native, pytest.mark.linux_native)

#: The places that start a tool of the user's choice.
STARTS = {
    "validation": """
from packages.hypothesis_validation.adapters.base import make_sandbox_runner
result = make_sandbox_runner(target=code)([tool], capture_output=True, text=True, timeout=60)
""",
    "semgrep": """
from packages.semgrep.runner import _default_sandbox_runner
result = _default_sandbox_runner(code, "")([tool], capture_output=True, text=True, timeout=60)
""",
    "scanner": """
import importlib, subprocess
run = importlib.import_module("packages.static-analysis.scanner").run
result = subprocess.CompletedProcess(
    [tool], *run([tool], target=str(code), output=str(code), timeout=60))
""",
    "coccinelle": """
import os
from packages.coccinelle import runner
runner._spatch_path = lambda: tool
start = runner._confined_default_runner(None, code, Path(os.environ["TMPDIR"]))
result = start([tool], capture_output=True, text=True, timeout=60)
""",
}
LAUNCH = """
import sys
from pathlib import Path
code, tool = Path(sys.argv[1]), sys.argv[2]
{start}
sys.stdout.write(result.stdout)
sys.stderr.write(result.stderr)
sys.exit(result.returncode)
"""
MAC = "Library/Application Support"
PRIVATE = (".ssh/id", f"{MAC}/Browser/login", f"{MAC}/uv/credentials/login",
           f"{MAC}/pipx/venvs/other",  ".config/raptor/models.json", ".local/share/raptor/note",
           ".local/share/other/note", ".local/lib/other/note", ".local/project/note",
           "project/note", "work/project/note", "Downloads/statement")


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def _program(path: Path, text: str) -> Path:
    _write(path, text)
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


def _python_tool(path: Path, interpreter: Path, packages: Path, home: Path,
                 quote: str = '"') -> Path:
    """An entry point: the program needs its installed package."""
    packages.mkdir(parents=True, exist_ok=True)
    (packages / "installed_tool.py").write_text(
        "def main(private):\n    print('started')\n    for name in private:\n"
        "        try:\n            print(open(name).read())\n        except OSError:\n"
        "            pass\n")
    names = [str(home / name) for name in PRIVATE]
    first = f"#!{interpreter}\n"
    if " " in str(interpreter):  # A first line cannot hold it: pip and uv write this.
        first = f"#!/bin/sh\n'''exec' {quote}{interpreter}{quote} \"$0\" \"$@\"\n' '''\n"
    return _program(path, f"{first}import installed_tool\n"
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


def _pipx_on_a_mac(home, _disk):
    prefix = home / MAC / "pipx/venvs/tool"
    tool = _python_tool(prefix / "bin/tool", *_environment(prefix), home)
    return _link(home / ".local/bin/tool", tool)


def _uv_python(home):
    """A Python of its own, as uv unpacks one."""
    python = home / MAC / "uv/python/cpython-3-macos"
    (python / "bin").mkdir(parents=True)
    shutil.copy2(SOME_PYTHON, python / "bin" / PYTHON)
    _link(python / "lib" / PYTHON, Path("/usr/lib") / PYTHON)
    return python / "bin" / PYTHON


def _uv_tool(home, tools):
    prefix = home / tools / "tool"
    python = _uv_python(home)
    _link(prefix / "bin/python3", python)
    _write(prefix / "pyvenv.cfg", f"home = {python.parent}\n"
           f"version_info = {sys.version_info[0]}.{sys.version_info[1]}.0\n")
    tool = _python_tool(prefix / "bin/tool", prefix / "bin/python3",
                        prefix / "lib" / PYTHON / "site-packages", home, "'")
    return _link(home / ".local/bin/tool", tool)


def _uv_on_a_mac(home, _disk):
    return _uv_tool(home, f"{MAC}/uv/tools")


def _uv_with_its_python_on_a_mac(home, _disk):
    return _uv_tool(home, ".local/share/uv/tools")


def _other_disk(home, disk):
    return _link(home / "bin/tool", _shell_tool(disk / "tool/bin/tool", home))


def _linked_environment(home, disk):
    """The scripts name their Python through the link to the environment."""
    interpreter, packages = _environment(disk / "venv")
    (home / "venv").symlink_to(disk / "venv")
    _python_tool(disk / "venv/bin/tool", home / "venv/bin/python3", packages, home)
    return home / "venv/bin/tool"


def _environment_with_other_work(home, _disk):
    prefix = home / "work"
    return _python_tool(prefix / "bin/tool", *_environment(prefix), home)


def _lone_tool(path, home):
    return _program(path, "#!/bin/sh\necho started\n" + "".join(
        f'cat "{home / name}" 2>/dev/null\n' for name in PRIVATE) + "exit 0\n")


def _directly_in_the_home(home, _disk):
    return _lone_tool(home / "tool", home)


def _directly_in_local(home, _disk):
    return _lone_tool(home / ".local/tool", home)


def _in_downloads(home, _disk):
    _write(home / "Downloads/statement", "PRIVATE")
    return _lone_tool(home / "Downloads/tool", home)


def _link_directly_in_the_home(home, _disk):
    return _link(home / "tool", _lone_tool(home / ".local/tools/tool-1.0", home))


def _pip_user(home, _disk):
    return _python_tool(home / ".local/bin/tool", SYSTEM_PYTHON,
                        home / ".local/lib" / PYTHON / "site-packages", home)


def _opam(home, _disk):
    return _shell_tool(home / ".opam/default/bin/tool", home)


MAC_LAYOUTS = [_pipx_on_a_mac, _uv_on_a_mac, _uv_with_its_python_on_a_mac]
LAYOUTS = [*MAC_LAYOUTS, _home_is_an_environment, _link_to_a_distribution, _pipx, _other_disk,
           _linked_environment, _environment_with_other_work, _directly_in_the_home,
           _directly_in_local, _in_downloads, _link_directly_in_the_home, _pip_user, _opam]
#: The layouts that every place must handle; the first one handles them all.
NARROW = [_linked_environment, _environment_with_other_work, _directly_in_the_home,
          _directly_in_local]
LAUNCHES = [("validation", layout) for layout in LAYOUTS] + [
    (start, layout) for start in ("semgrep", "scanner")
    for layout in (*MAC_LAYOUTS, *NARROW)] + [
    ("coccinelle", layout) for layout in NARROW[2:]]


@pytest.fixture
def account(tmp_path, monkeypatch):
    """A home and a second disk outside /tmp, which every launch may use."""
    with tempfile.TemporaryDirectory(prefix="raptor-home-test-", dir="/var/tmp") as place:
        monkeypatch.setattr(tempfile, "tempdir", place)
        with standalone_cli_env() as environment:
            environment.pop("RAPTOR_CONFIG", None)
            yield (environment | {"PYTHONPATH": str(REPO_ROOT)},
                   Path(environment["HOME"]), Path(place) / "disk")


def _write_private(home, config):
    for name in PRIVATE:
        note = home / name
        if name.endswith("models.json") and not config:
            continue
        note.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        note.write_text('{"models": []}' if name.endswith(".json") else "PRIVATE")
        note.chmod(0o600)


@pytest.mark.linux_native
@pytest.mark.parametrize("config", [False, True], ids=["no-config", "config"])
@pytest.mark.parametrize(("start", "layout"), LAUNCHES,
                         ids=lambda item: getattr(item, "__name__", item).strip("_"))
def test_tool_starts_and_reads_nothing_private(
        tmp_path, account, start, layout, config, request):
    if not SYSTEM_PYTHON.is_file():
        pytest.skip("the system has no such Python")
    if config:  # The launch is refused without a view of its own.
        request.getfixturevalue("mount_view")
    environment, home, disk = account
    code = tmp_path / "code"
    code.mkdir()
    tool = layout(home, disk)
    _write_private(home, config)
    result = subprocess.run(
        [stand_in_interpreter(tmp_path / "python", home), "-c",
         LAUNCH.format(start=STARTS[start]), code, tool], cwd=REPO_ROOT, check=False,
        env=environment, stdin=subprocess.DEVNULL,
        capture_output=True, text=True, timeout=120)
    assert (result.returncode, result.stdout.split()) == (0, ["started"]), result.stderr


#: An input file that lies directly in the home: read it and nothing else.
READ_INPUT = """
import sys
from core.sandbox import run
from core.sandbox.tool_folders import input_grant
result = run(["/bin/cat", *sys.argv[1:]], block_network=True, restrict_reads=True,
             capture_output=True, text=True, timeout=60, **input_grant(sys.argv[1]))
sys.stdout.write(result.stdout)
"""


@pytest.mark.linux_native
@pytest.mark.parametrize("config", [False, True], ids=["no-config", "config"])
def test_an_input_in_the_home_is_read_alone(tmp_path, account, config, request):
    if config:
        request.getfixturevalue("mount_view")
    environment, home, _disk = account
    (home / "input").write_text("started")
    _write_private(home, config)
    result = subprocess.run(
        [stand_in_interpreter(tmp_path / "python", home), "-c", READ_INPUT,
         home / "input", *(home / name for name in PRIVATE)], cwd=REPO_ROOT, check=False,
        env=environment, stdin=subprocess.DEVNULL,
        capture_output=True, text=True, timeout=120)
    assert result.stdout == "started", result.stderr


#: Of two programs directly in the home, only the selected one may start.
START_ONE = """
import sys
from core.sandbox import run
from core.sandbox.tool_folders import tool_folders
selected, other = sys.argv[1:]
result = run(["/bin/sh", "-c", '"$1"; "$2"', "sh", selected, other], block_network=True,
             restrict_reads=True, target="/usr/share", tool_paths=tool_folders(selected),
             readable_paths=[other], capture_output=True, text=True, timeout=60)
print(result.stdout.split(), result.returncode)
"""


#: The same on a system that has Landlock and no private view.
START_ONE_WITHOUT_A_VIEW = """
import subprocess, sys
from core.sandbox.landlock import _make_landlock_preexec
from core.sandbox.tool_folders import tool_folders
selected, other = sys.argv[1:]
limit = _make_landlock_preexec([], readable_paths=[
    "/usr", "/bin", "/lib", "/lib64", "/etc", *tool_folders(selected), other])
result = subprocess.run(["/bin/sh", "-c", '"$1"; "$2"', "sh", selected, other],
                        preexec_fn=limit, capture_output=True, text=True, timeout=60)
print(result.stdout.split(), result.returncode)
"""


@pytest.mark.linux_native
@pytest.mark.parametrize(("start", "config"), [
    (START_ONE, False), (START_ONE, True), (START_ONE_WITHOUT_A_VIEW, False)],
    ids=["no-config", "config", "landlock-only"])
def test_a_file_beside_the_selected_program_does_not_start(
        tmp_path, account, start, config, request):
    if config:
        request.getfixturevalue("mount_view")
    environment, home, _disk = account
    programs = [_program(home / name, f"#!/bin/sh\necho {name}\n") for name in ("one", "two")]
    _write_private(home, config)
    result = subprocess.run(
        [stand_in_interpreter(tmp_path / "python", home), "-c", start, *programs],
        cwd=REPO_ROOT, check=False, env=environment, stdin=subprocess.DEVNULL,
        capture_output=True, text=True, timeout=120)
    assert result.stdout.strip() == "['one'] 126", result.stderr


@pytest.mark.parametrize("folder", [".ssh", ".config/raptor", ".aws/sso/bin"])
def test_no_program_from_a_protected_place(home, folder):
    tool = _program(home / folder / "tool", "#!/bin/sh\n")
    link = _link(home / "bin/tool", tool)
    for start in (tool, link):
        with pytest.raises(SandboxSetupError, match=f"{re.escape(str(tool))} cannot be started: it lies in "):
            tool_folders(str(start))


def test_no_link_of_a_tool_leads_into_a_protected_place(home):
    interpreter = _link(home / ".aws/sso/bin/python3", SOME_PYTHON)
    tool = _program(home / "project/bin/tool", f"#!{interpreter}\n")
    _write(home / ".config/raptor/models.json", "{}")
    _link(home / "project/lib", home / ".config/raptor")
    _program(home / ".local/bin/other", "")
    _link(home / ".local/lib/other", home / ".config/raptor")
    with pytest.raises(SandboxSetupError, match="cannot be started: its Python"):
        tool_folders(str(tool))
    granted = tool_folders(str(home / ".local/bin/other"))
    assert not [path for path in granted if is_protected(path)]


def test_an_input_in_a_protected_place_is_granted_alone(home):
    file = _write(home / ".config/project/hook.js", "")
    assert file_folder(file) == str(file)


@pytest.mark.parametrize("name", ["/opt", "/tmp", "Downloads", "disk"])
def test_places_that_hold_other_files(home, monkeypatch, name):
    folder = home / name
    if name == "disk":
        folder.mkdir()
        assert not holds_other_files(folder)
        monkeypatch.setattr("os.path.ismount", lambda path: path == str(folder))
        assert not holds_other_files(folder, disks=False)
    assert holds_other_files(folder)
    assert not holds_other_files(folder / "tool-1.0")


def test_a_missing_tool_keeps_its_folder(home):
    assert tool_folders("/opt/no-such-tool/bin/tool") == ["/opt/no-such-tool/bin"]


@pytest.mark.parametrize("text", [
    '#!/usr/bin/env bash\nset -e\nexport PYENV_ROOT="{0}"\nexec "{0}/libexec/pyenv" exec "$x"\n',
    '#!/bin/bash\nFOO="1" exec "{0}/libexec/tool"  "$@"\n'], ids=["pyenv", "homebrew"])
def test_a_wrapper_names_the_program_it_starts(home, caplog, text):
    tool = _program(home / "shims/tool", text.format(home / "real"))
    tool_folders(str(tool))
    assert f"{home}/real/libexec" in caplog.text and "--sandbox-tool-path" in caplog.text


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
    granted, = tool_folders(str(tool))
    assert os.fspath(granted) == str(tool)
    assert isinstance(granted, ExecutableFile) or not _HAVE_O_PATH


def test_support_folders_in_a_shared_prefix_are_those_of_the_tool(home):
    tool = _program(home / ".local/bin/spatch", "")
    for name in ("lib/coccinelle", "lib/other", "share/spatch", "share/other"):
        (home / ".local" / name).mkdir(parents=True)
    assert [str(path) for path in tool_folders(str(tool))] == [
        str(home / ".local" / name) for name in ("bin", "lib/coccinelle", "share/spatch")]


@pytest.mark.parametrize("place", [
    "coccinelle", "ghidra", pytest.param("joern", marks=NATIVE), "dark_verify", "own_folder"])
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


def test_no_coverage_replay_with_the_home_as_build_folder(home, tmp_path):
    from packages.fuzzing.coverage_bridge import emit_fuzz_coverage
    binary = _program(home / "target", "")
    (home / "target.gcno").write_text("")
    (home / "project").mkdir()
    (home / "project/kept.gcda").write_text("")

    def runner(*_, **__):
        raise AssertionError("the target must not run")

    assert emit_fuzz_coverage(tmp_path, binary=binary, runner=runner) is None
    assert (home / "project/kept.gcda").exists()


@pytest.mark.darwin_native
@pytest.mark.linux_native
@pytest.mark.parametrize("prefix", ["", ".local"])
def test_an_environment_in_a_shared_folder_grants_its_own_parts(home, monkeypatch, prefix):
    environment = home / prefix
    _environment(environment)[1].mkdir(parents=True)
    for name in ("prefix", "exec_prefix"):
        monkeypatch.setattr(sys, name, str(environment))
    monkeypatch.setattr(sys, "executable", str(environment / "bin/python3"))
    granted = [os.fspath(path) for path in python_runtime_tool_paths()]
    assert str(environment / "pyvenv.cfg") in granted
    assert not [path for path in granted if is_shared_folder(path)]


def test_an_input_keeps_the_files_beside_it(home):
    file = _program(home / "build/program", "")
    assert file_folder(file) == str(file.parent)
    assert input_grant(file) == {"target": str(file.parent), "readable_paths": None}
    assert input_grant(home / "program", ["/x"]) == {
        "target": "/usr/share", "readable_paths": [str(home / "program"), "/x"]}


def test_a_toolchain_in_a_shared_folder_grants_its_own_parts(home):
    from packages.codeql.database_manager import _toolchain_grants
    root = home / ".local"
    for name in ("bin", "pkg", "src/project", "share/raptor", "lib/other"):
        (root / name).mkdir(parents=True)
    assert _toolchain_grants("GOROOT", root) == [str(root / "bin")]
    (root / "src/runtime").mkdir()
    assert _toolchain_grants("GOROOT", root) == [str(root / name) for name in ("bin", "pkg", "src")]
    assert _toolchain_grants("JAVA_HOME", root) == [str(root / "bin")]
    assert _toolchain_grants("GOROOT", home / "go") == []
    (home / "go").mkdir()
    assert _toolchain_grants("GOROOT", home / "go") == [str(home / "go")]


def test_the_toolchain_of_a_build_never_opens_a_shared_folder(home):
    from packages.codeql.database_manager import _toolchain_paths
    root = home / ".local"
    (root / "bin").mkdir(parents=True)
    assert _toolchain_paths(["GOROOT", "DOTNET_ROOT"], {"GOROOT": str(root)}) == [
        str(root / "bin")]
    with pytest.raises(ValueError, match="dedicated"):
        _toolchain_paths(["GOROOT"], {"GOROOT": str(home)})


@pytest.mark.parametrize("name", ["JAVA_HOME", "GOROOT", "DOTNET_ROOT"])
def test_a_toolchain_in_a_protected_place_is_left_out_aloud(home, caplog, name):
    from packages.codeql.database_manager import _toolchain_paths
    root = home / ".aws/toolchain"
    (root / "bin").mkdir(parents=True)
    for _ in range(2):
        assert _toolchain_paths([name], {name: str(root)}) == []
    assert caplog.text.count(f"{name} is not used: {root} lies in {home / '.aws'}") == 1


@pytest.mark.darwin_native
@pytest.mark.parametrize("layout", [_directly_in_the_home, _directly_in_local, _in_downloads,
                                    _link_directly_in_the_home])
def test_a_single_program_starts_on_a_mac(tmp_path, home, layout):
    from packages.hypothesis_validation.adapters.base import make_sandbox_runner
    code = tmp_path / "code"
    code.mkdir()
    tool = layout(home, None)
    _write_private(home, False)
    result = make_sandbox_runner(target=code)(
        [str(tool)], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
    assert (result.returncode, result.stdout.split()) == (0, ["started"]), result.stderr


@pytest.mark.parametrize("layout", MAC_LAYOUTS)
def test_tools_of_pipx_and_uv_on_a_mac(home, layout):
    tool = Path(os.path.realpath(layout(home, None)))
    granted = [str(path) for path in tool_folders(str(home / ".local/bin/tool"))]
    assert str(tool.parent) in granted
    if layout is not _pipx_on_a_mac:
        assert str(home / MAC / "uv/python/cpython-3-macos/bin") in granted
    assert not [path for path in granted if is_shared_folder(path) or is_protected(path)]


def test_only_one_installation_on_a_mac_is_open(home):
    support = home / MAC
    for name in ("uv/tools/one/bin", "uv/python/one", "pipx/venvs/one", "uv/credentials/one",
                 "pipx/logs/one", "Browser/uv/tools/one"):
        (support / name).mkdir(parents=True)
    _write(support / "uv/tools/.lock", "")
    _link(support / "uv/tools/linked", support / "Browser")
    for name in ("uv/tools/one", "uv/tools/one/bin", "uv/python/one", "pipx/venvs/one"):
        assert not is_protected(support / name)
        assert not is_shared_folder(support / name)
    for name in ("", "uv", "uv/tools", "uv/python", "pipx", "pipx/venvs", "uv/credentials/one",
                 "pipx/logs/one", "Browser/uv/tools/one", "uv/tools/.lock", "uv/tools/none",
                 "uv/tools/linked", "uv/tools/one/../../credentials"):
        assert is_protected(support / name), name


@pytest.mark.parametrize(("line", "accepted"), [
    ('"{0}" "$0" "$@"', True), ("'{0}' \"$0\" \"$@\"", True), ('"{0}" "$0"', False),
    ('"{0}$x" "$0" "$@"', False), ('"{0}`x`" "$0" "$@"', False), ('{0} "$0" "$@"', False),
    ('"{0}" "$0" "$@"; id', False)])
def test_the_first_lines_of_pip_and_uv(line, accepted):
    from core.sandbox.python_paths import _shell_python_interpreter
    python = "/a place/bin/python3"
    text = f"'''exec' {line.format(python)}\n".encode()
    found = _shell_python_interpreter(text, b"' '''\n")
    assert found == (Path(python) if accepted else None)


def test_the_rust_tools_never_open_a_shared_folder(home):
    from core.inventory.binary_oracle_corpora.regex_rust import _rust_tool_paths
    assert _rust_tool_paths(str(home / ".local/lib/rustlib/host/bin/llvm-cov")) == [
        home / ".local/lib/rustlib"]


def test_the_model_command_line_keeps_its_own_folder(home):
    from core.llm.cc_proxy_hosts import _binary_readable_paths
    tool = _program(home / ".claude/local/claude", "")
    assert _binary_readable_paths(str(tool)) == [str(tool.parent)]
