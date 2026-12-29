"""Shell/Python entry points retain narrow, nonexecuting runtime discovery."""

import subprocess

import pytest

from core.sandbox.python_paths import python_tool_paths


def _launcher(tmp_path, monkeypatch, *, prefix_name='home', copied=False):
    home = tmp_path / prefix_name
    binary = home / 'bin'
    binary.mkdir(parents=True)
    interpreter = binary / 'python'
    interpreter.write_text('#!/bin/sh\nexit 99\n')
    interpreter.chmod(0o700)
    configuration = home / 'pyvenv.cfg'
    configuration.write_text('home = /usr/bin\nversion = 3.14.4\n')
    library = home / 'lib/python3.14'
    library.mkdir(parents=True)
    (home / '.aws').mkdir()
    selected_dir = tmp_path / 'copied-bin' if copied else binary
    selected_dir.mkdir(exist_ok=True)
    selected = selected_dir / 'semgrep'
    quoted = "'" + str(interpreter).replace("'", "'\"'\"'") + "'"
    header = '#!/bin/sh\n' + "'''exec' " + quoted + ' "$0" "$@"\n' + "' '''\n"
    selected.write_text(header + 'raise RuntimeError("never executed")\n')
    monkeypatch.setenv('HOME', str(home))
    return selected, interpreter, configuration, library


@pytest.mark.parametrize('prefix_name', ['home', 'space in home', "apostrophe's home", 'héritage'])
@pytest.mark.parametrize('copied', [False, True])
@pytest.mark.parametrize('aliased_root', [False, True])
def test_shell_launcher_discovers_only_its_python_runtime(
    tmp_path, monkeypatch, prefix_name, copied, aliased_root,
):
    if aliased_root:
        physical = tmp_path / 'physical'
        physical.mkdir()
        alias = tmp_path / 'alias'
        alias.symlink_to(physical, target_is_directory=True)
        tmp_path = alias
    selected, interpreter, configuration, library = _launcher(
        tmp_path, monkeypatch, prefix_name=prefix_name, copied=copied,
    )

    def forbidden(*args, **kwargs):
        raise AssertionError('runtime discovery must not execute a launcher')

    monkeypatch.setattr(subprocess, 'Popen', forbidden)
    candidates = (selected.parent, interpreter.parent, configuration, library)
    expected = {str(spelling) for path in candidates for spelling in (path, path.resolve())}
    assert set(python_tool_paths(str(selected))) == expected


@pytest.mark.parametrize('change', [
    lambda text: text.replace('"$@"', '"$*"'),
    lambda text: text.replace('"$0"', '"another.py"'),
    lambda text: text.replace('"$@"', '"$@"; exit 0'),
    lambda text: text.replace("'''exec'", "X=value exec"),
    lambda text: text.replace("' '''\n", "' ''' # changed\n"),
    lambda text: text.replace('#!/bin/sh', '#!/bin/bash'),
    lambda text: text.replace("'''exec' '", "'''exec' 'relative/", 1),
    lambda text: text.replace('bin/python', 'bin/not-python'),
    lambda text: text.replace('"$@"', '"$@"\x00'),
    lambda text: text.replace("'''exec'", "'''exec' " + ' ' * 4096),
])
def test_unrecognized_shell_forms_do_not_supply_runtime_grants(tmp_path, monkeypatch, change):
    selected, _, configuration, library = _launcher(tmp_path, monkeypatch)
    selected.write_text(change(selected.read_text()))
    paths = python_tool_paths(str(selected))
    assert str(configuration) not in paths
    assert str(library) not in paths


def _double_quoted(text, interpreter):
    """The line as pip writes it for a path with spaces."""
    quoted = "'" + str(interpreter).replace("'", "'\"'\"'") + "'"
    assert text.count(quoted) == 1
    return text.replace(quoted, f'"{interpreter}"')


@pytest.mark.parametrize('prefix_name', ['home', 'space in home', "apostrophe's home"])
def test_a_launcher_with_double_quotes_is_understood(tmp_path, monkeypatch, prefix_name):
    selected, interpreter, configuration, library = _launcher(tmp_path, monkeypatch, prefix_name=prefix_name)
    selected.write_text(_double_quoted(selected.read_text(), interpreter))
    paths = python_tool_paths(str(selected))
    assert str(configuration) in paths and str(library) in paths


@pytest.mark.parametrize('prefix_name', ['a $HOME', 'a $(id)', 'a `id`', 'a \\ b', 'a " b'])
def test_a_shell_would_change_this_path_between_double_quotes(tmp_path, monkeypatch, prefix_name):
    selected, interpreter, configuration, library = _launcher(tmp_path, monkeypatch, prefix_name=prefix_name)
    assert str(library) in python_tool_paths(str(selected)), 'understood between single quotes'
    selected.write_text(_double_quoted(selected.read_text(), interpreter))
    paths = python_tool_paths(str(selected))
    assert str(configuration) not in paths and str(library) not in paths


def test_shell_launcher_library_alias_cannot_expose_home(tmp_path, monkeypatch):
    selected, interpreter, configuration, library = _launcher(tmp_path, monkeypatch)
    library.rmdir()
    library.symlink_to(interpreter.parent.parent, target_is_directory=True)
    paths = python_tool_paths(str(selected))
    assert str(configuration) in paths
    assert str(library) not in paths
    assert str(interpreter.parent.parent) not in paths


def test_shell_launcher_invalid_utf8_is_not_interpreted(tmp_path, monkeypatch):
    selected, _, configuration, library = _launcher(tmp_path, monkeypatch)
    selected.write_bytes(selected.read_bytes().replace(b"'''exec'", b"'''exec' \xff"))
    paths = python_tool_paths(str(selected))
    assert str(configuration) not in paths and str(library) not in paths
