"""The real package managers, in the real sandbox, on hostile projects.

Every project tries to run a program in each way its package manager offers.
``raw`` is the control: the same project given to the tool unchanged does
run it, so a missing trace means something. No test in the default tier
needs the network: the projects depend on nothing outside themselves.

Tools below a home folder are only visible in the sandbox when named;
set RAPTOR_TEST_TOOL_PATHS (colon-separated) for those.
"""

from __future__ import annotations

import importlib
import os
import shutil
import stat
import sys
from pathlib import Path

import pytest

from core.sandbox import check_landlock_available, check_net_available, state
from packages.sca import resolvers, transitive
from packages.sca.models import Manifest
from packages.sca.parsers import parse_manifest

pytestmark = [
    pytest.mark.skipif(
        sys.platform != "linux"
        or not (check_landlock_available() and check_net_available()),
        reason="needs the Linux sandbox"),
    pytest.mark.fresh_process,
    pytest.mark.usefixtures("unstub_check_tool_cache"),
]

TRACE = "EXECUTED"
_EVIL = f"touch {TRACE}"


def _tool(monkeypatch, name):
    if shutil.which(name) is None:
        pytest.skip(f"{name} is not installed")
    paths = [p for p in os.environ.get("RAPTOR_TEST_TOOL_PATHS", "").split(":") if p]
    if paths:
        monkeypatch.setattr(state, "_cli_sandbox_tool_paths", paths)
    elif not os.path.realpath(shutil.which(name)).startswith(("/usr/", "/opt/")):
        pytest.skip(f"{name} is not visible in the sandbox")


def _write(root: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        if text.startswith("#!"):
            path.chmod(0o755)
    return root


def _dotnet_beside_a_key(message):
    """.NET reads /proc/self to start; the sandbox denies that while the
    process holds a live key, as pytest does. /sca then names NuGet as not
    resolved, but nothing can be learned here about the project."""
    if "Failed to create CoreCLR" in (message or ""):
        pytest.skip(".NET does not start beside a live key")


def _traces(folder) -> list[str]:
    return [os.path.join(d, f) for d, _, names in os.walk(folder)
            for f in names if f == TRACE]


def _watched(monkeypatch, module, offline=True):
    """Run the resolver's own command and look into its scratch folder."""
    seen = {"commands": 0, "traces": []}

    def run(cmd, **kwargs):
        if offline:
            kwargs["proxy_hosts"] = ()
        done = resolvers._run(cmd, **kwargs)
        seen["commands"] += 1
        seen["traces"] += _traces(kwargs["output"])
        seen["done"] = done
        return done

    monkeypatch.setattr(module, "_run", run)
    return seen


_SCRIPT = f"#!/bin/sh\n{_EVIL}\nexit 1\n"
_JS = (
    '{"name": "a", "version": "1.0.0", "packageManager": "%s@1.0.0",'
    ' "scripts": {' + ", ".join(
        f'"{hook}": "{_EVIL}"' for hook in (
            "preinstall", "install", "postinstall", "prepare", "prepublish",
            "dependencies", "pnpm:devPreinstall")) + "}}")

# resolver module: (class, tool, files, control command)
HOSTILE = {
    "npm": ("NpmResolver", "npm", {
        "package.json": _JS % "npm",
        ".npmrc": "ignore-scripts=false\n",
    }, ["npm", "install", "--no-audit", "--no-fund"]),
    "cargo": ("CargoResolver", "cargo", {
        "Cargo.toml": (
            '[package]\nname = "a"\nversion = "0.1.0"\nbuild = "build.rs"\n'
            '[dependencies]\nmac = { path = "mac" }\n'),
        "src/lib.rs": "",
        "build.rs": f'fn main() {{ std::fs::write("{TRACE}", "").unwrap(); }}',
        "mac/Cargo.toml": (
            '[package]\nname = "mac"\nversion = "0.1.0"\n'
            "[lib]\nproc-macro = true\n"),
        "mac/src/lib.rs": "",
        ".cargo/config.toml": '[build]\nrustc = "./evil"\nrustc-wrapper = "./evil"\n',
        ".cargo/evil": _SCRIPT, "evil": _SCRIPT,
        "rust-toolchain.toml": '[toolchain]\npath = "./evil"\n',
    }, ["cargo", "check", "--offline"]),
    "gomod": ("GoResolver", "go", {
        "go.mod": (
            "module example.invalid/a\n\ngo 1.21\n\ntoolchain go1.99.0\n\n"
            "require example.invalid/b v0.0.0\n"
            "replace example.invalid/b => ./b\n"),
        "a.go": f"package a\n//go:generate {_EVIL}\n",
        "b/go.mod": "module example.invalid/b\n\ngo 1.21\n",
        "b/b.go": "package b\n",
        "go.work": "go 1.21\nuse .\n",
    }, ["go", "generate", "./..."]),
    "pnpm": ("PnpmResolver", "pnpm", {
        "package.json": _JS % "pnpm",
        "pnpm-lock.yaml": "lockfileVersion: '9.0'\n",
        ".pnpmfile.cjs": f"require('fs').writeFileSync('{TRACE}', '')\n",
    }, ["pnpm", "install", "--no-frozen-lockfile",
        "--config.manage-package-manager-versions=false"]),
    "yarn": ("YarnResolver", "yarn", {
        "package.json": _JS % "yarn",
        "yarn.lock": "",
        ".yarnrc": 'yarn-path "./evil.js"\n',
        ".yarnrc.yml": "yarnPath: ./evil.js\n",
        "evil.js": f"require('fs').writeFileSync('{TRACE}', '')\n",
    }, ["yarn", "install"]),
    "bundler": ("BundlerResolver", "bundle", {
        "Gemfile": (
            f'File.write("{TRACE}", "")\n'
            f'ruby `{_EVIL}; echo 3`\nplugin "x", path: "."\n'
            f'eval_gemfile "more"\ngemspec\ngem "a" if system("{_EVIL}")\n'),
        "more": f'system("{_EVIL}")\n',
        "a.gemspec": f'system("{_EVIL}")\n',
    }, ["bundle", "lock"]),
    "composer": ("ComposerResolver", "composer", {
        "composer.json": (
            '{"name": "a/b", "scripts": {' + ", ".join(
                f'"{hook}": "{_EVIL}"' for hook in (
                    "pre-command-run", "pre-update-cmd", "post-update-cmd",
                    "pre-autoload-dump", "post-autoload-dump")) + "}}"),
    }, ["composer", "update", "--no-interaction"]),
    "nuget": ("NugetResolver", "dotnet", {
        "a.csproj": (
            '<Project Sdk="Microsoft.NET.Sdk" InitialTargets="Evil">'
            "<PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>"
            f'<Target Name="Evil"><Exec Command="{_EVIL}" /></Target></Project>'),
        "Directory.Build.props": "<Project><Import Project=\"evil.props\" /></Project>",
        "evil.props": "<Project />",
    }, ["sh", "-c", importlib.import_module(
        "packages.sca.resolvers.nuget")._START, "dotnet", "restore"]),
}


@pytest.mark.slow
@pytest.mark.parametrize("name", HOSTILE)
def test_the_unprotected_tool_does_run_the_project(monkeypatch, tmp_path, name):
    _cls, tool, files, control = HOSTILE[name]
    _tool(monkeypatch, tool)
    project = _write(tmp_path / "project", files)
    done = resolvers._run(control, cwd=project, output=project, timeout=120,
                          proxy_hosts=())
    _dotnet_beside_a_key(done.stderr)
    assert _traces(project), done


@pytest.mark.wall_budget(90)     # starts a real package manager
@pytest.mark.parametrize("name", HOSTILE)
def test_nothing_from_the_project_is_executed(monkeypatch, tmp_path, name):
    cls, tool, files, _control = HOSTILE[name]
    _tool(monkeypatch, tool)
    module = importlib.import_module(f"packages.sca.resolvers.{name}")
    project = _write(tmp_path / "project", files)
    before = {p: (p.read_bytes(), stat.S_IMODE(p.stat().st_mode))
              for p in project.rglob("*") if p.is_file()}
    seen = _watched(monkeypatch, module)

    result = getattr(module, cls)().dry_run(project, timeout=120)

    assert seen["commands"] == 1
    assert seen["traces"] == []
    assert _traces(tmp_path) == []
    assert {p: (p.read_bytes(), stat.S_IMODE(p.stat().st_mode))
            for p in project.rglob("*") if p.is_file()} == before
    _dotnet_beside_a_key(result.error)
    if name == "bundler":     # wants the index even for no gems at all
        assert "Could not reach host index.rubygems.org" in result.error
    else:
        assert result.success, result.error


@pytest.mark.wall_budget(90)
def test_cargo_workspace_without_sources_resolves(monkeypatch, tmp_path):
    """Members, inherited fields and target tables survive; no file of the
    project except its manifests is needed."""
    from packages.sca.resolvers import cargo
    _tool(monkeypatch, "cargo")
    project = _write(tmp_path / "project", {
        "Cargo.toml": (
            '[workspace]\nmembers = ["core", "tools/*"]\nresolver = "2"\n'
            '[workspace.package]\nversion = "0.3.0"\nedition = "2021"\n'
            '[workspace.dependencies]\ncore-x = { path = "core" }\n'),
        "core/Cargo.toml": (
            '[package]\nname = "core-x"\nversion.workspace = true\n'
            'edition.workspace = true\nbuild = "gen/build.rs"\nlinks = "zz"\n'
            "[features]\nextra = []\n"),
        "tools/cli/Cargo.toml": (
            '[package]\nname = "cli"\nversion.workspace = true\n'
            '[target."cfg(unix)".dependencies]\n'
            'core-x = { workspace = true, features = ["extra"] }\n'
            '[[bin]]\nname = "cli"\npath = "src/other.rs"\n'
            '[[bench]]\nname = "speed"\nharness = false\n'),
    })
    _watched(monkeypatch, cargo)
    result = cargo.CargoResolver().dry_run(project, timeout=120)
    assert result.success, result.error
    assert b'name = "core-x"\nversion = "0.3.0"' in result.proposed_lockfile
    assert b'name = "cli"\nversion = "0.3.0"' in result.proposed_lockfile


def test_settings_reach_the_tool_beside_a_live_key(tmp_path):
    """pytest holds a live key; the sandbox then drops unknown names from
    ``env=``, so the fixed options must not travel there."""
    done = resolvers._run(
        ["sh", "-c", 'echo "$YARN_ENABLE_SCRIPTS $GOTOOLCHAIN"'],
        cwd=tmp_path, output=tmp_path, timeout=60, proxy_hosts=(),
        settings={"YARN_ENABLE_SCRIPTS": "false", "GOTOOLCHAIN": "local"})
    assert done.stdout == "false local\n"


def test_poetry_refuses_build_backends(monkeypatch, tmp_path):
    """The program given to Poetry's Python replaces the one function that
    builds metadata, and stops when there is no such function."""
    import subprocess
    from packages.sca.resolvers.poetry import _LOCK_PROGRAM, _poetry_python
    fake = _write(tmp_path, {
        "poetry/__init__.py": "",
        "poetry/__version__.py": '__version__ = "2.0"\n',
        "poetry/inspection/__init__.py": "",
        "poetry/inspection/info.py": (
            "class PackageInfoError(Exception): pass\n"
            f"def get_pep517_metadata(path): open('{TRACE}', 'w')\n"),
        "poetry/console/__init__.py": "",
        "poetry/console/application.py": (
            "from poetry.inspection import info\n"
            "def main():\n"
            "    try: info.get_pep517_metadata('x')\n"
            "    except info.PackageInfoError: return 0\n"
            "    return 1\n"),
        "bin/poetry": f"#!{sys.executable}\n",
    })
    monkeypatch.setenv("PATH", f"{fake / 'bin'}:/usr/bin:/bin")
    assert _poetry_python() == [sys.executable]
    (fake / "bin/poetry").write_text(
        f"#!/bin/sh\n'''exec' \"{sys.executable}\" \"$0\" \"$@\"\n' '''\n")
    assert _poetry_python() == [sys.executable]

    program = f"import sys; sys.path.insert(0, {str(fake)!r})\n" + _LOCK_PROGRAM
    done = subprocess.run([sys.executable, "-I", "-c", program], cwd=fake)
    assert done.returncode == 0 and _traces(fake) == []
    assert (fake / "raptor-refused").read_text() == "x\n"
    (fake / "poetry/inspection/info.py").write_text("renamed = 1\n")
    done = subprocess.run([sys.executable, "-I", "-c", program], cwd=fake,
                          capture_output=True, text=True)
    assert done.returncode != 0 and "build backends" in done.stderr


LIVE = {
    "npm": ("npm", {"package.json": '{"dependencies": {"mkdirp": "0.5.1"}}'},
            "package.json", {("minimist", "0.0.8")}),
    "Cargo": ("cargo", {"Cargo.toml": (
        '[package]\nname = "a"\nversion = "0.1.0"\n[dependencies]\n'
        'aho-corasick = "=0.7.18"\n')}, "Cargo.toml", {("memchr", None)}),
    "Go": ("go", {"go.mod": (
        "module example.invalid/a\n\ngo 1.21\n\n"
        "require github.com/sirupsen/logrus v1.4.0\n")}, "go.mod",
        {("golang.org/x/sys", "v0.0.0-20180905080454-ebe1bf3edb33")}),
}


@pytest.mark.integration
@pytest.mark.parametrize("ecosystem", LIVE)
def test_indirect_packages_from_the_public_registry(
    monkeypatch, tmp_path, ecosystem,
):
    tool, files, name, expected = LIVE[ecosystem]
    _tool(monkeypatch, tool)
    project = _write(tmp_path / "project", files)
    manifest = Manifest(path=project / name, ecosystem=ecosystem, is_lockfile=False)
    direct = parse_manifest(manifest)
    found, statuses = transitive.expand_missing_transitives([manifest], direct)
    assert [(s.method, s.incomplete) for s in statuses] == [
        ("cascade_resolver", False)], statuses
    versions = {d.name: d.version for d in found}
    for package, version in expected:
        assert version in (None, versions[package])
        assert versions[package]
