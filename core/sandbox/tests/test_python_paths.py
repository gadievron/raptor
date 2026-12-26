"""Tests for core.sandbox.python_paths — Python runtime discovery for sandbox allowlists."""

from __future__ import annotations

from unittest.mock import patch

from core.sandbox._pathpin import PythonRuntimeAlias, _HAVE_O_PATH


def _pathnames(paths):
    return [p.alias if isinstance(p, PythonRuntimeAlias) else p for p in paths]

import pytest

from core.sandbox.python_paths import python_runtime_tool_paths, _under_system_prefix


class TestUnderSystemPrefix:

    def test_usr_lib(self):
        assert _under_system_prefix("/usr/lib/python3.14") is True

    def test_usr_exact(self):
        assert _under_system_prefix("/usr") is True

    def test_lib64(self):
        assert _under_system_prefix("/lib64/x86_64-linux-gnu") is True

    def test_opt_homebrew(self):
        assert _under_system_prefix("/opt/homebrew/Frameworks") is False

    def test_home(self):
        assert _under_system_prefix("/home/user/.pyenv/versions/3.14") is False

    def test_nix(self):
        assert _under_system_prefix("/nix/store/abc-python3") is False


class TestPythonRuntimeToolPaths:

    def test_system_python_returns_empty(self, tmp_path):
        """A standard /usr/lib Python should produce no extra paths."""
        with patch("core.sandbox.python_paths.sys") as mock_sys:
            mock_sys.prefix = "/usr"
            mock_sys.base_prefix = "/usr"
            mock_sys.exec_prefix = "/usr"
            mock_sys.base_exec_prefix = "/usr"
            mock_sys.executable = "/usr/bin/python3"
            result = python_runtime_tool_paths()
        assert result == []

    def test_framework_install(self, tmp_path):
        """Homebrew/Xcode framework prefix outside /usr must be included."""
        fw = tmp_path / "Python.framework" / "Versions" / "3.14"
        fw.mkdir(parents=True)
        with patch("core.sandbox.python_paths.sys") as mock_sys:
            mock_sys.prefix = str(fw)
            mock_sys.base_prefix = str(fw)
            mock_sys.exec_prefix = str(fw)
            mock_sys.base_exec_prefix = str(fw)
            mock_sys.executable = "/usr/bin/python3"
            result = python_runtime_tool_paths()
        assert str(fw.resolve()) in result

    def test_virtualenv_both_prefixes(self, tmp_path):
        """Venv prefix and base_prefix should both appear when distinct."""
        venv = tmp_path / "venv"
        base = tmp_path / "base-python"
        venv.mkdir()
        base.mkdir()
        with patch("core.sandbox.python_paths.sys") as mock_sys:
            mock_sys.prefix = str(venv)
            mock_sys.base_prefix = str(base)
            mock_sys.exec_prefix = str(venv)
            mock_sys.base_exec_prefix = str(base)
            mock_sys.executable = str(venv / "bin" / "python3")
            (venv / "bin").mkdir()
            result = python_runtime_tool_paths()
        resolved_venv = str(venv.resolve())
        resolved_base = str(base.resolve())
        assert resolved_venv in result
        assert resolved_base in result

    @pytest.mark.parametrize("nested", [False, True])
    def test_running_python_grants_version_alias(self, tmp_path, monkeypatch, nested):
        home = tmp_path / "home"
        venv_bin = home / "venv/bin"
        venv_bin.mkdir(parents=True)
        base = home / "runtimes/python-3.14.2"
        (base / "bin").mkdir(parents=True)
        (base / "bin/python3.14").write_bytes(b"interpreter")
        alias = home / "runtimes/python-3.14"
        alias.symlink_to(base, target_is_directory=True)
        executable = venv_bin / "python"
        executable.symlink_to(alias / "bin/python3.14")
        if nested:
            launcher = venv_bin / "python3"
            launcher.symlink_to(executable.name)
            executable = launcher

        monkeypatch.setenv("HOME", str(home))
        with patch("core.sandbox.python_paths.sys") as runtime:
            runtime.prefix = runtime.exec_prefix = str(venv_bin.parent)
            runtime.base_prefix = runtime.base_exec_prefix = str(base)
            runtime.executable = str(executable)
            paths = _pathnames(python_runtime_tool_paths())
            unrelated = home / "runtimes/unrelated"
            unrelated.mkdir()
            runtime.base_prefix = runtime.base_exec_prefix = str(unrelated)
            unrelated_paths = _pathnames(python_runtime_tool_paths())
        assert str(base) in paths
        assert str(alias if _HAVE_O_PATH else base) in paths
        assert str(alias) not in unrelated_paths
        assert str(home) not in paths

    def test_running_python_keeps_alias_before_final_link(self, tmp_path, monkeypatch):
        home = tmp_path / "home"
        venv_bin = home / "venv/bin"
        venv_bin.mkdir(parents=True)
        base = home / "runtimes/python-3.14.2"
        (base / "bin").mkdir(parents=True)
        binary = base / "bin/python3.14"
        binary.write_bytes(b"interpreter")
        (base / "bin/python3").symlink_to(binary)
        alias = home / "runtimes/python-3.14"
        alias.symlink_to(base, target_is_directory=True)
        executable = venv_bin / "python"
        executable.symlink_to(alias / "bin/python3")

        monkeypatch.setenv("HOME", str(home))
        with patch("core.sandbox.python_paths.sys") as runtime:
            runtime.prefix = runtime.exec_prefix = str(venv_bin.parent)
            runtime.base_prefix = runtime.base_exec_prefix = str(base)
            runtime.executable = str(executable)
            paths = _pathnames(python_runtime_tool_paths())
        assert str(alias if _HAVE_O_PATH else base) in paths

    def test_exec_prefix_differs_from_prefix(self, tmp_path):
        """Debian multiarch: exec_prefix != prefix — both must appear."""
        prefix = tmp_path / "prefix"
        exec_prefix = tmp_path / "exec-prefix"
        prefix.mkdir()
        exec_prefix.mkdir()
        with patch("core.sandbox.python_paths.sys") as mock_sys:
            mock_sys.prefix = str(prefix)
            mock_sys.base_prefix = str(prefix)
            mock_sys.exec_prefix = str(exec_prefix)
            mock_sys.base_exec_prefix = str(exec_prefix)
            mock_sys.executable = "/usr/bin/python3"
            result = python_runtime_tool_paths()
        assert str(prefix.resolve()) in result
        assert str(exec_prefix.resolve()) in result

    def test_executable_parent_included(self, tmp_path):
        """The directory containing python3 must be included if outside /usr."""
        bindir = tmp_path / "opt" / "bin"
        bindir.mkdir(parents=True)
        with patch("core.sandbox.python_paths.sys") as mock_sys:
            mock_sys.prefix = "/usr"
            mock_sys.base_prefix = "/usr"
            mock_sys.exec_prefix = "/usr"
            mock_sys.base_exec_prefix = "/usr"
            mock_sys.executable = str(bindir / "python3")
            result = python_runtime_tool_paths()
        assert str(bindir.resolve()) in result

    def test_deduplication(self, tmp_path):
        """Same resolved path from multiple attrs should appear once."""
        d = tmp_path / "python"
        d.mkdir()
        with patch("core.sandbox.python_paths.sys") as mock_sys:
            mock_sys.prefix = str(d)
            mock_sys.base_prefix = str(d)
            mock_sys.exec_prefix = str(d)
            mock_sys.base_exec_prefix = str(d)
            mock_sys.executable = "/usr/bin/python3"
            result = python_runtime_tool_paths()
        assert result.count(str(d.resolve())) == 1

    def test_nonexistent_prefix_skipped(self, tmp_path):
        """A prefix pointing to a nonexistent directory is silently dropped."""
        ghost = tmp_path / "does-not-exist"
        with patch("core.sandbox.python_paths.sys") as mock_sys:
            mock_sys.prefix = str(ghost)
            mock_sys.base_prefix = "/usr"
            mock_sys.exec_prefix = "/usr"
            mock_sys.base_exec_prefix = "/usr"
            mock_sys.executable = "/usr/bin/python3"
            result = python_runtime_tool_paths()
        assert str(ghost) not in result

    def test_missing_attrs_handled(self):
        """Gracefully handles a sys module missing expected attributes."""
        class BareModule:
            pass
        with patch("core.sandbox.python_paths.sys", BareModule()):
            result = python_runtime_tool_paths()
        assert result == []

    def test_symlink_resolved(self, tmp_path):
        """Symlinked prefix resolves to the real directory."""
        real = tmp_path / "real-python"
        real.mkdir()
        link = tmp_path / "link-python"
        link.symlink_to(real)
        with patch("core.sandbox.python_paths.sys") as mock_sys:
            mock_sys.prefix = str(link)
            mock_sys.base_prefix = str(link)
            mock_sys.exec_prefix = str(link)
            mock_sys.base_exec_prefix = str(link)
            mock_sys.executable = "/usr/bin/python3"
            result = python_runtime_tool_paths()
        assert str(real.resolve()) in result
        assert str(link) not in result


def test_selected_tool_home_rooted_venv_does_not_grant_home(tmp_path, monkeypatch):
    from core.sandbox.python_paths import python_tool_paths
    home = tmp_path / 'home'
    binary = home / 'bin'
    binary.mkdir(parents=True)
    base = tmp_path / 'base'
    (base / 'bin').mkdir(parents=True)
    python = base / 'bin/python3.14'
    python.write_text('#!/bin/sh\ntouch should-never-execute\n')
    python.chmod(0o755)
    (binary / 'python3').symlink_to(python)
    (home / 'pyvenv.cfg').write_text('home = ' + str(base / 'bin'))
    library = home / 'lib/python3.14'
    library.mkdir(parents=True)
    (base / 'lib/python3.14').mkdir(parents=True)
    (home / '.aws').mkdir()
    tool = binary / 'semgrep'
    tool.write_text('#!' + str(binary / 'python3') + '\n')
    tool.chmod(0o755)
    monkeypatch.setenv('HOME', str(home))
    paths = python_tool_paths(str(tool))
    assert str(binary) in paths
    assert str(library) in paths
    assert str(home / 'pyvenv.cfg') in paths
    assert str(base / 'lib/python3.14') in paths
    assert str(home) not in paths
    assert str(home / '.aws') not in paths
    assert not (tmp_path / 'should-never-execute').exists()


def test_selected_tool_env_shebang_and_symlink_launcher(tmp_path, monkeypatch):
    from core.sandbox.python_paths import python_tool_paths
    binary = tmp_path / 'venv/bin'
    binary.mkdir(parents=True)
    python = binary / 'python3.14'
    python.write_text('not executed')
    python.chmod(0o755)
    tool = binary / 'semgrep'
    tool.write_text('#!/usr/bin/env -S python3.14 -I\n')
    tool.chmod(0o755)
    links = tmp_path / 'links'
    links.mkdir()
    (links / 'semgrep').symlink_to(tool)
    library = tmp_path / 'venv/lib/python3.14'
    library.mkdir(parents=True)
    monkeypatch.setenv('PATH', str(binary))
    paths = python_tool_paths(str(links / 'semgrep'))
    assert str(links) in paths
    assert str(binary) in paths
    assert str(library) in paths


def test_selected_tool_does_not_read_non_regular_launcher(tmp_path):
    import os
    from core.sandbox.python_paths import python_tool_paths
    fifo = tmp_path / 'tool'
    os.mkfifo(fifo)
    assert python_tool_paths(str(fifo)) == [str(tmp_path)]


def test_selected_tool_library_alias_cannot_expose_home(tmp_path, monkeypatch):
    from core.sandbox.python_paths import python_tool_paths
    home = tmp_path / 'home'
    home.mkdir()
    monkeypatch.setenv('HOME', str(home))
    environment = tmp_path / 'venv'
    (environment / 'bin').mkdir(parents=True)
    (environment / 'lib').mkdir()
    (environment / 'lib/python3.14').symlink_to(home, target_is_directory=True)
    python = environment / 'bin/python3.14'
    python.write_text('not executed')
    python.chmod(0o755)
    paths = python_tool_paths(str(python))
    assert str(home) not in paths
    assert str(environment / 'lib/python3.14') not in paths


def test_running_home_rooted_python_never_grants_home(tmp_path, monkeypatch):
    import sysconfig
    home = tmp_path / 'home'
    (home / 'bin').mkdir(parents=True)
    library = home / 'lib' / ('python' + sysconfig.get_python_version())
    library.mkdir(parents=True)
    (home / 'pyvenv.cfg').write_text('home = /usr/bin')
    monkeypatch.setenv('HOME', str(home))
    with patch('core.sandbox.python_paths.sys') as runtime:
        runtime.prefix = runtime.exec_prefix = str(home)
        runtime.base_prefix = runtime.base_exec_prefix = '/usr'
        runtime.executable = str(home / 'bin/python3')
        paths = python_runtime_tool_paths()
    assert str(home) not in paths
    assert str(home / 'bin') in paths
    assert str(library) in paths
    assert str(home / 'pyvenv.cfg') in paths


def test_running_python_rejects_runtime_alias_to_home(tmp_path, monkeypatch):
    import sysconfig
    home = tmp_path / 'home'
    home.mkdir()
    (home / 'lib').mkdir()
    (home / 'lib' / ('python' + sysconfig.get_python_version())).symlink_to(home)
    monkeypatch.setenv('HOME', str(home))
    with patch('core.sandbox.python_paths.sys') as runtime:
        runtime.prefix = runtime.exec_prefix = str(home)
        runtime.base_prefix = runtime.base_exec_prefix = '/usr'
        runtime.executable = '/usr/bin/python3'
        assert str(home) not in python_runtime_tool_paths()


def test_home_override_does_not_expose_account_home_prefix(tmp_path, monkeypatch):
    import sysconfig
    from types import SimpleNamespace
    account = tmp_path / 'account'
    (account / 'bin').mkdir(parents=True)
    library = account / 'lib' / ('python' + sysconfig.get_python_version())
    library.mkdir(parents=True)
    configured = tmp_path / 'configured-home'
    configured.mkdir()
    monkeypatch.setenv('HOME', str(configured))
    with patch('pwd.getpwuid', return_value=SimpleNamespace(pw_dir=str(account))), \
            patch('core.sandbox.python_paths.sys') as runtime:
        runtime.prefix = runtime.exec_prefix = str(account)
        runtime.base_prefix = runtime.base_exec_prefix = '/usr'
        runtime.executable = str(account / 'bin/python3')
        paths = python_runtime_tool_paths()
    assert str(account) not in paths
    assert str(account / 'bin') in paths
    assert str(library) in paths


@pytest.mark.parametrize("directory", ["lib", "lib64"])
@pytest.mark.parametrize("linked", [False, True])
def test_selected_tool_grants_exact_shared_runtime(tmp_path, monkeypatch, directory, linked):
    from core.sandbox.python_paths import python_tool_paths
    home = tmp_path / "home"
    (home / "bin").mkdir(parents=True)
    prefix = tmp_path / "base" if linked else home
    (prefix / "bin").mkdir(parents=True, exist_ok=True)
    library = prefix / directory
    library.mkdir()
    runtime = library / "libpython3.14.so.1.0"
    runtime.write_bytes(b"selected runtime")
    alias = library / "libpython3.14.so"
    alias.symlink_to(runtime.name)
    (library / "libpython3.13.so.1.0").write_bytes(b"other runtime")
    (library / "credentials").write_bytes(b"private")
    python = home / "bin/python3.14"
    selected = prefix / "bin/python3.14"
    selected.write_text("not executed")
    if linked:
        python.symlink_to(selected)
    tool = home / "bin/semgrep"
    tool.write_text("#!" + str(python) + "\n")
    monkeypatch.setenv("HOME", str(home))
    paths = python_tool_paths(str(tool))
    assert str(runtime) in paths
    assert str(alias) in paths
    assert str(library) not in paths
    assert str(home) not in paths
    assert str(library / "credentials") not in paths
    assert str(library / "libpython3.13.so.1.0") not in paths


@pytest.mark.parametrize("nested", [False, True])
def test_selected_python_grants_version_alias(tmp_path, monkeypatch, nested):
    from core.sandbox.python_paths import python_tool_paths

    home = tmp_path / "home"
    venv_bin = home / "venv/bin"
    venv_bin.mkdir(parents=True)
    runtime = home / "runtimes/python-3.14.2"
    (runtime / "bin").mkdir(parents=True)
    (runtime / "lib/python3.14").mkdir(parents=True)
    (runtime / "bin/python3.14").write_bytes(b"interpreter")
    alias = home / "runtimes/python-3.14"
    alias.symlink_to(runtime, target_is_directory=True)
    selected = venv_bin / "python3.14"
    selected.symlink_to(alias / "bin/python3.14")
    if nested:
        launcher = venv_bin / "python3"
        launcher.symlink_to(selected.name)
        selected = launcher

    monkeypatch.setenv("HOME", str(home))
    paths = _pathnames(python_tool_paths(str(selected)))
    assert str((alias if _HAVE_O_PATH else runtime) / "bin") in paths
    assert str((alias if _HAVE_O_PATH else runtime) / "lib/python3.14") in paths
    assert str(runtime / "bin") in paths
    assert str(home) not in paths


def test_selected_python_does_not_grant_private_intermediate_directory(tmp_path, monkeypatch):
    from core.sandbox.python_paths import python_tool_paths

    home = tmp_path / "home"
    venv_bin = home / "venv/bin"
    alternate_bin = home / "alternatives/bin"
    runtime_bin = home / "runtimes/python-3.14.2/bin"
    for directory in (venv_bin, alternate_bin, runtime_bin):
        directory.mkdir(parents=True)
    binary = runtime_bin / "python3.14"
    binary.write_bytes(b"interpreter")
    (alternate_bin / "python3").symlink_to(binary)
    private = alternate_bin / "private-token"
    private.write_text("secret")
    selected = venv_bin / "python3"
    selected.symlink_to(alternate_bin / "python3")

    monkeypatch.setenv("HOME", str(home))
    paths = _pathnames(python_tool_paths(str(selected)))
    assert str(alternate_bin / "python3") not in paths
    assert str(alternate_bin) not in paths
    assert str(private) not in paths
    assert str(home) not in paths


def test_selected_python_keeps_runtime_alias_without_private_intermediate(tmp_path, monkeypatch):
    from core.sandbox.python_paths import python_tool_paths

    home = tmp_path / "home"
    selected_bin = home / "venv/bin"
    private_bin = home / "private/bin"
    runtime = home / "runtimes/python-3.14.2"
    for directory in (selected_bin, private_bin, runtime / "bin", runtime / "lib/python3.14"):
        directory.mkdir(parents=True)
    (runtime / "bin/python3.14").write_bytes(b"interpreter")
    alias = home / "runtimes/python-3.14"
    alias.symlink_to(runtime, target_is_directory=True)
    (private_bin / "python3").symlink_to(alias / "bin/python3.14")
    (private_bin / "secret").write_text("private")
    selected = selected_bin / "python3"
    selected.symlink_to(private_bin / "python3")

    monkeypatch.setenv("HOME", str(home))
    paths = _pathnames(python_tool_paths(str(selected)))
    assert str((alias if _HAVE_O_PATH else runtime) / "bin") in paths
    assert str((alias if _HAVE_O_PATH else runtime) / "lib/python3.14") in paths
    assert str(private_bin) not in paths
    assert str(private_bin / "python3") not in paths
    assert str(private_bin / "secret") not in paths


def test_selected_shared_runtime_alias_cannot_expose_home(tmp_path, monkeypatch):
    from core.sandbox.python_paths import python_tool_paths
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    prefix = tmp_path / "runtime"
    (prefix / "bin").mkdir(parents=True)
    (prefix / "lib").mkdir()
    python = prefix / "bin/python3.14"
    python.write_text("not executed")
    alias = prefix / "lib/libpython3.14.so.1.0"
    alias.symlink_to(home, target_is_directory=True)
    paths = python_tool_paths(str(python))
    assert str(alias) not in paths
    assert str(home) not in paths
