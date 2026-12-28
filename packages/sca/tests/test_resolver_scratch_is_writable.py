"""A resolver's tool can write its result where the resolver reads it back.

Runs a stand-in package manager in the real sandbox. The scratch folder used
to be read-only in there, so no lockfile ever came back.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from core.sandbox import check_landlock_available, check_net_available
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
            cwd=project, timeout=120, proxy_hosts=(), output=venv)
        assert (done.returncode, done.stdout.strip()) == (0, "ready"), done.stderr


def test_single_pip_run_may_write_its_environment(monkeypatch, tmp_path):
    seen = {}

    def run(cmd, **options):
        seen.update(options)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(pip, "_run", run)
    pip.PipResolver()._run_pip_compile_in_venv(tmp_path, "requirements.txt", 5)
    assert seen["output"].name.startswith("raptor-sca-venv-")
