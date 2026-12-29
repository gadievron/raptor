"""Literal preflight filename selection without timing transport or real dispatch."""

from pathlib import Path
import sys
from unittest.mock import patch

import pytest

from core.testing.module_registry import module_registry_scope

_TESTS = Path(__file__).resolve().parent
with (
    module_registry_scope("test_ci_test_timings", "test_scope", "codeql_scope"),
    patch.object(sys, "path", [str(_TESTS.parent / "scripts"), str(_TESTS), *sys.path]),
):
    import test_scope as scope
    import test_ci_test_timings as _timing_tests

if (_timing_tests.__file__ is None or Path(_timing_tests.__file__).resolve()
        != Path(__file__).with_name("test_ci_test_timings.py").resolve()):
    raise ImportError("timing fixture belongs to a different checkout")
assert scope is _timing_tests.scope
filename_preflight = _timing_tests.filename_preflight

_RESERVED_FILENAMES = [
    'core/tests/test_owned[case].py',
    'core/tests/[owned]/test_case.py',
    'core/tests/test_base.py::test_other.py',
    'core/tests/dir::case/test_other.py',
]


@pytest.mark.parametrize('name', _RESERVED_FILENAMES[:2])
def test_preflight_refuses_reserved_physical_filenames(filename_preflight, tmp_path, name):
    target = tmp_path / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text('# Inert source; never imported.\n')
    with pytest.raises(ValueError, match='pytest selection'):
        filename_preflight.changed_test_files([name], tmp_path)



@pytest.mark.parametrize('name', _RESERVED_FILENAMES[:2])
def test_preflight_reports_selection_refusal_before_outputs_or_run(filename_preflight, tmp_path, monkeypatch, capsys, name):
    target = tmp_path / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text('# Inert source; never imported.\n')
    output = tmp_path / 'output'
    output.write_text('previous=value\n')
    monkeypatch.setenv('GITHUB_OUTPUT', str(output))
    monkeypatch.setattr(filename_preflight, 'changed_paths', lambda *_: [name])
    calls = []
    monkeypatch.setattr(filename_preflight, 'run_tests', lambda *args: calls.append(args) or 0)
    assert filename_preflight.main(['--base', 'a' * 40, '--repo', str(tmp_path), '--run']) == 2
    assert calls == []
    assert output.read_text() == 'previous=value\n'
    assert 'pytest selection' in capsys.readouterr().err



@pytest.mark.parametrize('name', ['core/tests/test_λ.py', 'core/tests/test_closing].py'])
def test_valid_filename_punctuation_and_unicode_still_round_trip(filename_preflight, tmp_path, monkeypatch, name):
    monkeypatch.delenv('RAPTOR_TEST_DURATIONS', raising=False)
    target = tmp_path / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text('# Inert source.\n')
    assert filename_preflight.changed_test_files([name], tmp_path) == [name]
    assert scope.batch_matrix([Path(name)])[0]['files'] == name



def test_preflight_keeps_its_direct_whitespace_filename_support(filename_preflight, tmp_path):
    name = 'core/tests/test_with spaces.py'
    target = tmp_path / name
    target.parent.mkdir(parents=True)
    target.write_text('# Inert source.\n')
    assert filename_preflight.changed_test_files([name], tmp_path) == [name]



def test_preflight_direct_api_preserves_intentional_node_selectors(filename_preflight, tmp_path):
    from types import ModuleType
    from core.testing.module_registry import mock_module_registry

    fake = ModuleType('pytest')
    calls = []
    fake.main = lambda args: calls.append(args) or 0
    selector = 'test_base.py::test_example[owned]'
    with mock_module_registry({'pytest': fake}):
        assert filename_preflight.run_tests([selector], tmp_path) == 0
    assert calls == [[selector]]



@pytest.mark.parametrize('mode', ['base', 'line-list'])
@pytest.mark.parametrize('name', ['@owned_test.py', '--owned_test.py'])
def test_preflight_formats_only_generated_file_arguments(filename_preflight, tmp_path, monkeypatch, mode, name):
    (tmp_path / name).write_text('# Inert source; never imported.\n')
    assert filename_preflight.changed_test_files([name], tmp_path) == [name]
    output = tmp_path / 'output'
    monkeypatch.setenv('GITHUB_OUTPUT', str(output))
    calls = []
    monkeypatch.setattr(filename_preflight, 'run_tests', lambda args, repo: calls.append(args) or 0)
    args = ['--repo', str(tmp_path), '--run']
    if mode == 'base':
        monkeypatch.setattr(filename_preflight, 'changed_paths', lambda *_: [name])
        args += ['--base', 'a' * 40]
    else:
        changed = tmp_path / 'changed'
        changed.write_text(name + '\n')
        args += ['--changed-files', str(changed)]
    assert filename_preflight.main(args) == 0
    assert calls == [['./' + name]]
    fields = dict(line.split('=', 1) for line in output.read_text().splitlines())
    assert fields['run'] == 'true'
    if mode == 'line-list':
        assert fields['test_files'] == './' + name
    else:
        assert 'test_files' not in fields



def test_legacy_space_list_refuses_whitespace_before_publish_or_run(filename_preflight, tmp_path, monkeypatch):
    name = 'core/tests/test_with spaces.py'
    target = tmp_path / name
    target.parent.mkdir(parents=True)
    target.write_text('# Inert source.\n')
    changed = tmp_path / 'changed'
    changed.write_text(name + '\n')
    output = tmp_path / 'output'
    output.write_text('previous=value\n')
    monkeypatch.setenv('GITHUB_OUTPUT', str(output))
    calls = []
    monkeypatch.setattr(filename_preflight, 'run_tests', lambda *args: calls.append(args) or 0)
    assert filename_preflight.main(['--repo', str(tmp_path), '--changed-files', str(changed), '--run']) == 2
    assert calls == []
    assert output.read_text() == 'previous=value\n'



def test_modern_direct_preflight_keeps_whitespace_arguments(filename_preflight, tmp_path, monkeypatch):
    name = 'core/tests/test_with spaces.py'
    target = tmp_path / name
    target.parent.mkdir(parents=True)
    target.write_text('# Inert source.\n')
    output = tmp_path / 'output'
    monkeypatch.setenv('GITHUB_OUTPUT', str(output))
    monkeypatch.setattr(filename_preflight, 'changed_paths', lambda *_: [name])
    calls = []
    monkeypatch.setattr(filename_preflight, 'run_tests', lambda args, repo: calls.append(args) or 0)
    assert filename_preflight.main(['--repo', str(tmp_path), '--base', 'a' * 40, '--run']) == 0
    assert calls == [[name]]
    assert output.read_text() == 'run=true\n'
