"""A resolver's tool can write its result where the resolver reads it back.

Runs a stand-in package manager in the real sandbox. The scratch folder used
to be read-only in there, so no lockfile ever came back.
"""

from __future__ import annotations

import contextlib
import subprocess
import sys
from pathlib import Path

import pytest

from core.sandbox import check_landlock_available, check_net_available
from core.sandbox.errors import SandboxSetupError
from packages.sca import resolvers
from packages.sca.resolvers import (
    bundler, cargo, composer, gomod, npm, nuget, pip, pnpm, poetry, yarn,
)

pytestmark = [
    pytest.mark.fresh_process,
    pytest.mark.skipif(
        sys.platform != "linux"
        or not (check_landlock_available() and check_net_available()),
        reason="needs the Linux sandbox",
    ),
]


@pytest.fixture(params=["tmp", "elsewhere"])
def temp_root(request, monkeypatch, tmp_path):
    """The temporary folder: the usual one, and one the user chose."""
    import tempfile

    root = "/tmp" if request.param == "tmp" else str(tmp_path / "scratch")
    Path(root).mkdir(exist_ok=True)
    monkeypatch.setenv("TMPDIR", root)
    monkeypatch.setattr(tempfile, "tempdir", None)
    return root


def _with_stand_in(monkeypatch, module, script):
    """Keep the resolver and the sandbox real; replace only the tool."""
    if module is poetry:
        monkeypatch.setattr(poetry, "_poetry_python", lambda: [sys.executable])
    monkeypatch.setattr(module, "_check_tool", lambda _tool: True)
    monkeypatch.setattr(
        module, "_run",
        lambda _cmd, **kwargs: resolvers._run(
            ["sh", "-c", script], **{**kwargs, "proxy_hosts": ()}))


@pytest.mark.parametrize(("module", "resolver", "manifest", "lockfile"), [
    (npm, npm.NpmResolver, "package.json", "package-lock.json"),
    (cargo, cargo.CargoResolver, "Cargo.toml", "Cargo.lock"),
    (yarn, yarn.YarnResolver, "package.json", "yarn.lock"),
    (pnpm, pnpm.PnpmResolver, "package.json", "pnpm-lock.yaml"),
    (poetry, poetry.PoetryResolver, "pyproject.toml", "poetry.lock"),
    (composer, composer.ComposerResolver, "composer.json", "composer.lock"),
])
def test_lockfile_comes_back_and_project_stays_unchanged(
    temp_root, monkeypatch, tmp_path, module, resolver, manifest, lockfile,
):
    project = tmp_path / "project"
    project.mkdir()
    (project / manifest).write_text("{}")
    _with_stand_in(
        monkeypatch, module,
        f"cat {manifest} > {lockfile} && echo written >> {lockfile}; "
        f"touch {project}/planted 2>/dev/null; exit 0")
    result = resolver().dry_run(project, timeout=60)
    assert result.success, result.error
    assert result.proposed_lockfile == b"{}written\n"
    assert [p.name for p in project.iterdir()] == [manifest]


def test_go_answer_comes_back_and_project_stays_unchanged(
    temp_root, monkeypatch, tmp_path,
):
    """Go's answer is what it prints; it still needs a writable folder."""
    project = tmp_path / "project"
    project.mkdir()
    (project / "go.mod").write_text("module a\n")
    _with_stand_in(
        monkeypatch, gomod,
        "cat go.mod > go.sum && echo example.com/m v1.0.0 && cat go.sum >&2; "
        f"touch {project}/planted 2>/dev/null; exit 0")
    result = gomod.GoResolver().dry_run(project, timeout=60)
    assert result.success, result.error
    assert b"\texample.com/m v1.0.0 // indirect\n" in result.proposed_lockfile
    assert result.raw_output.endswith("module a")
    assert [p.name for p in project.iterdir()] == ["go.mod"]


@pytest.mark.parametrize(("module", "resolver", "manifest", "text", "given", "lockfile"), [
    (bundler, bundler.BundlerResolver, "Gemfile", "gem 'rack'\n", "Gemfile",
     "Gemfile.lock"),
    (nuget, nuget.NugetResolver, "app.csproj",
     "<Project><TargetFramework>net8.0</TargetFramework></Project>",
     "raptor.csproj", "packages.lock.json"),
])
def test_lockfile_of_a_rewritten_manifest_comes_back(
    temp_root, monkeypatch, tmp_path, module, resolver, manifest, text, given,
    lockfile,
):
    project = tmp_path / "project"
    project.mkdir()
    (project / manifest).write_text(text)
    _with_stand_in(
        monkeypatch, module,
        f"test -s {given} && echo written > {lockfile}; "
        f"touch {project}/planted 2>/dev/null; exit 0")
    result = resolver().dry_run(project, timeout=60)
    assert result.success, result.error
    assert result.proposed_lockfile == b"written\n"
    assert [p.name for p in project.iterdir()] == [manifest]


def test_a_link_left_as_lockfile_is_not_followed(temp_root, monkeypatch, tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    (project / "package.json").write_text("{}")
    outside = tmp_path / "outside"
    outside.write_text("private")
    _with_stand_in(monkeypatch, npm, f"ln -s {outside} package-lock.json")
    result = npm.NpmResolver().dry_run(project, timeout=60)
    assert result.proposed_lockfile is None
    assert "no readable regular lockfile" in result.error  # The tool itself succeeded.


def test_pip_venv_setup_works_in_the_sandbox(temp_root, tmp_path):
    resolver = pip.PipResolver()
    project = tmp_path / "project"
    project.mkdir()
    with resolver._venv_dir() as venv:
        done = resolvers._run(
            ["sh", "-c", resolver._venv_setup_script(venv) + "echo ready"],
            cwd=project, timeout=120, proxy_hosts=(), output=venv,
            tool_paths=pip._python_folders())
        assert (done.returncode, done.stdout.strip()) == (0, "ready"), done.stderr


@pytest.mark.parametrize("settings", [None, {"SOME_SETTING": "1"}])
@pytest.mark.parametrize("linked", [False, True])
def test_a_tool_outside_the_system_folders_starts(monkeypatch, tmp_path, linked, settings):
    """As Go in /opt/go/1.24, with or without a link to it in a folder on PATH."""
    install, project, links = (tmp_path / name for name in ("install", "project", "links"))
    for folder in (install / "bin", project, links):
        folder.mkdir(parents=True)
    tool = install / "bin/some-tool"
    tool.write_text('#!/bin/sh\ncat "$(dirname "$(readlink -f "$0")")/../data"\n')
    tool.chmod(0o755)
    (install / "data").write_text("own data")
    if linked:
        (links / "some-tool").symlink_to(tool)
    first = links if linked else install / "bin"
    monkeypatch.setenv("PATH", f"{first}:/usr/bin:/bin")
    # This test's own folder may be below the home of the account that runs it.
    monkeypatch.setattr(resolvers, "_below_a_home", lambda _path: False)
    monkeypatch.setattr(resolvers, "_holds_private_files", lambda _folder: False)
    done = resolvers._run(["some-tool"], cwd=project, timeout=60, proxy_hosts=(), settings=settings)
    assert (done.returncode, done.stdout) == (0, "own data"), done.stderr
    folders = resolvers._install_folders(str(first / "some-tool"))
    assert str(install) in folders and str(tmp_path) not in folders


def test_only_the_folder_of_a_tool_is_shown(monkeypatch):
    monkeypatch.setattr(resolvers.os.path, "isfile", lambda _path: True)
    monkeypatch.setattr(resolvers.os.path, "realpath", lambda path, **_options: str(path))
    assert resolvers._install_folders("/opt/go/1.24/bin/go") == ["/opt/go/1.24"]
    for path in ("/opt/bin/go", "/opt/go", "/usr/bin/go", "/usr/local/go/bin/go",
                 "/home/someone/go/bin/go", "go"):
        assert resolvers._install_folders(path) == [], path


def _tool(folder):
    (folder / "bin").mkdir(parents=True)
    tool = folder / "bin/some-tool"
    tool.write_text("#!/bin/sh\necho started\n")
    tool.chmod(0o755)
    return tool


@pytest.mark.parametrize("layout", ["linked home", "home inside", "home itself", "config", "data"])
def test_a_folder_with_private_files_is_never_shown(monkeypatch, tmp_path, layout):
    from core.sandbox import python_paths

    monkeypatch.setattr(resolvers, "_below_a_home", lambda _path: False)
    install, home = tmp_path / "install", tmp_path / "elsewhere"
    tool = _tool(install)
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    monkeypatch.setenv("RAPTOR_CONFIG", str(tmp_path / "config/models.json"))
    if layout == "linked home":
        home.symlink_to(install)
    elif layout == "home inside":
        home = install / "home"
    elif layout == "home itself":
        home = install
    elif layout == "config":
        monkeypatch.setenv("RAPTOR_CONFIG", str(install / "models.json"))
    else:
        monkeypatch.setenv("XDG_DATA_HOME", str(install / "data"))
    monkeypatch.setenv("HOME", str(home))
    # The account's own home may hold this test's folder.
    monkeypatch.setattr(python_paths, "_home_roots", lambda: (home.resolve(),))
    assert resolvers._install_folders(str(tool)) == []


def test_an_ordinary_install_folder_is_shown(monkeypatch, tmp_path):
    """The control for the test above."""
    from core.sandbox import python_paths

    monkeypatch.setattr(resolvers, "_below_a_home", lambda _path: False)
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "elsewhere"))
    monkeypatch.setenv("RAPTOR_CONFIG", str(tmp_path / "config/models.json"))
    monkeypatch.setattr(python_paths, "_home_roots", lambda: (tmp_path / "elsewhere",))
    if str(tmp_path.resolve()).startswith(("/home/", "/Users/")):
        monkeypatch.setattr(resolvers.os.path, "isfile", lambda _path: True)
        monkeypatch.setattr(resolvers.os.path, "realpath", lambda path, **_options: str(path))
        assert resolvers._install_folders("/opt/tool/bin/some-tool") == ["/opt/tool"]
    else:
        assert resolvers._install_folders(str(_tool(tmp_path / "install"))) == [str(tmp_path / "install")]


@pytest.mark.parametrize("command", ["./wrapper", "some-tool"])
def test_the_project_does_not_choose_what_is_shown(monkeypatch, tmp_path, command):
    """A wrapper that is a link, and a folder of the project that is on PATH."""
    project = tmp_path / "project"
    project.mkdir()
    tool = _tool(tmp_path / "private")
    (project / "wrapper").symlink_to(tool)
    (project / "some-tool").symlink_to(tool)
    monkeypatch.setenv("PATH", f"{project}:/usr/bin:/bin")
    monkeypatch.chdir(project)
    monkeypatch.setattr(resolvers, "_below_a_home", lambda _path: False)
    monkeypatch.setattr(resolvers, "_holds_private_files", lambda _folder: False)
    shown = []
    install_folders = resolvers._install_folders
    monkeypatch.setattr(resolvers, "_install_folders",
                        lambda path: shown.extend(install_folders(path)) or shown)
    try:
        done = resolvers._run([command], cwd=project, timeout=60, proxy_hosts=())
    except SandboxSetupError:
        pass  # Beside a key, a program that is not in the sandbox may be refused earlier.
    else:
        assert done.returncode == 127 and "started" not in done.stdout
    assert shown == [], "the folder of the project's choice was looked up"


@pytest.mark.parametrize("entry", [".", "./node_modules/.bin"])
def test_a_relative_folder_on_path_is_not_shown(monkeypatch, tmp_path, entry):
    """RAPTOR starts at the top of the repository, the tool runs in a folder below."""
    top = tmp_path / "project"
    (top / "sub").mkdir(parents=True)
    links = top / entry
    links.mkdir(parents=True, exist_ok=True)
    (links / "some-tool").symlink_to(_tool(tmp_path / "private"))
    monkeypatch.setenv("PATH", f"{entry}:/usr/bin:/bin")
    monkeypatch.chdir(top)
    monkeypatch.setattr(resolvers, "_below_a_home", lambda _path: False)
    monkeypatch.setattr(resolvers, "_holds_private_files", lambda _folder: False)
    looked_up = []
    monkeypatch.setattr(resolvers, "_install_folders", lambda path: looked_up.append(path) or [])
    with contextlib.suppress(SandboxSetupError):
        assert resolvers._run(["some-tool"], cwd=top / "sub", timeout=60, proxy_hosts=()).returncode == 127
    assert looked_up == []


def test_single_pip_run_may_write_its_environment(monkeypatch, tmp_path):
    seen = {}

    def run(cmd, **options):
        seen.update(options)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(pip, "_run", run)
    pip.PipResolver()._run_pip_compile_in_venv(tmp_path, "requirements.txt", 5)
    assert seen["output"].name.startswith("raptor-sca-venv-")
    assert seen["tool_paths"] == pip._python_folders()


def test_an_interpreter_outside_the_system_folders_is_shown(monkeypatch):
    monkeypatch.setattr("core.sandbox.python_paths.python_runtime_tool_paths", lambda: ["runtime"])
    for place, shown in (("/usr/bin/python3", []), ("/opt/python/3.14/bin/python3", ["runtime"])):
        monkeypatch.setattr(pip, "_real_python", lambda place=place: place)
        assert pip._python_folders() == shown
