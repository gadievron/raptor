"""Do not silently change selected filenames in whitespace-list CI outputs."""

from collections import Counter
import os
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
with patch.object(sys, 'path', [str(SCRIPTS), *sys.path]):
    import test_scope as scope

assert Path(scope.__file__).resolve() == SCRIPTS / 'test_scope.py'


@pytest.mark.parametrize('separator', [' ', '\t', '\n', '\r', '\u2003'])
def test_matrix_refuses_filenames_that_consumers_would_split(monkeypatch, separator):
    monkeypatch.delenv('RAPTOR_TEST_DURATIONS', raising=False)
    files = [Path('core/tests/test_one.py'), Path(f'core/tests/test_{separator}two.py')]
    with pytest.raises(ValueError, match='whitespace'):
        scope.batch_matrix(files)


@pytest.mark.parametrize('separator', [' ', '\t', '\n', '\r', '\u2003'])
def test_all_tiers_are_validated_before_any_output_or_scratch_write(tmp_path, separator):
    output = []
    scratch = tmp_path / 'matrix.json'
    result = {
        'python': {'run': True, 'files': [Path('core/tests/test_ok.py')],
                   'matrix': [{'batch': 1, 'files': 'core/tests/test_ok.py'}]},
        'sandbox': {'run': True, 'files': [Path(f'core/sandbox/tests/test_{separator}two.py')]},
    }
    with pytest.raises(ValueError, match='whitespace'):
        scope._emit_outputs(result, lambda *args: output.append(args), python_matrix_out=scratch)
    assert output == []
    assert not scratch.exists()


def test_ordinary_unicode_paths_and_duplicate_inventory_are_preserved(monkeypatch):
    monkeypatch.delenv('RAPTOR_TEST_DURATIONS', raising=False)
    files = [Path('core/tests/test_λ.py'), Path('core/tests/test_one.py'),
             Path('core/tests/test_one.py')]
    matrix = scope.batch_matrix(files, target_per_batch=1)
    assert Counter(name for row in matrix for name in row['files'].split()) == Counter(map(str, files))
    outputs = {}
    scope._emit_outputs({'python': {'run': True, 'files': files, 'matrix': matrix}},
                        lambda key, value: outputs.__setitem__(key, value))
    assert outputs['python'] == 'true'
    assert Counter(outputs['python_files'].split()) == Counter(map(str, files))


@pytest.mark.parametrize('separator', [' ', '\n'])
def test_original_scope_cli_refuses_ambiguous_full_dispatch(tmp_path, separator):
    target = tmp_path / 'core/tests' / f'test_{separator}owned.py'
    target.parent.mkdir(parents=True)
    target.write_text('def test_owned(): pass\n')
    output = tmp_path / 'outputs'
    env = dict(os.environ, GITHUB_OUTPUT=str(output), PYTHONDONTWRITEBYTECODE='1')
    process = subprocess.run([sys.executable, '-B', str(SCRIPTS / 'test_scope.py'),
                              '--repo', str(tmp_path)],
                             cwd=tmp_path, env=env, capture_output=True, text=True, timeout=10)
    assert process.returncode == 2, process.stdout + process.stderr
    assert 'whitespace' in process.stderr
    assert not output.exists() or 'python=' not in output.read_text()



_RESERVED_FILENAMES = [
    'core/tests/test_owned[case].py',
    'core/tests/[owned]/test_case.py',
    'core/tests/test_base.py::test_other.py',
    'core/tests/dir::case/test_other.py',
]


@pytest.fixture(scope='module')
def filename_preflight():
    import importlib.util

    script = SCRIPTS / 'preflight_scope.py'
    spec = importlib.util.spec_from_file_location('filename_preflight', script)
    module = importlib.util.module_from_spec(spec)
    borrowed = sys.path
    contents = list(sys.path)
    spec.loader.exec_module(module)
    assert Path(module.__file__).resolve() == script
    assert sys.path is borrowed and sys.path == contents
    return module


@pytest.mark.parametrize('name', _RESERVED_FILENAMES)
def test_matrix_refuses_pytest_selection_syntax_in_physical_filenames(monkeypatch, name):
    monkeypatch.delenv('RAPTOR_TEST_DURATIONS', raising=False)
    with pytest.raises(ValueError, match='pytest selection'):
        scope.batch_matrix([Path(name)])


@pytest.mark.parametrize('name', _RESERVED_FILENAMES)
def test_reserved_filename_is_refused_before_any_gate_or_matrix_write(tmp_path, name):
    output = []
    scratch = tmp_path / 'matrix.json'
    result = {'python': {'run': True, 'files': [Path('core/tests/test_ok.py')],
                         'matrix': [{'batch': 1, 'files': 'core/tests/test_ok.py'}]},
              'sandbox': {'run': True, 'files': [Path(name)]}}
    with pytest.raises(ValueError, match='pytest selection'):
        scope._emit_outputs(result, lambda *args: output.append(args), python_matrix_out=scratch)
    assert output == []
    assert not scratch.exists()


@pytest.mark.parametrize('name', _RESERVED_FILENAMES)
def test_driver_resolution_stays_neutral_for_planning_inventory(tmp_path, name):
    assert scope.resolve_test_drivers([Path(name)], tmp_path) == [Path(name)]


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


def test_pinned_pytest_resolver_explains_the_physical_filename_limit(tmp_path):
    # Exercise the installed resolver only: no collection, imports or test run.
    from _pytest.main import resolve_collection_argument

    bracketed = tmp_path / 'test_owned[case].py'
    bracketed.write_text('# Inert source.\n')
    with pytest.raises(pytest.UsageError):
        resolve_collection_argument(tmp_path, bracketed.name, 0)
    base = tmp_path / 'test_base.py'
    base.write_text('# Inert source.\n')
    physical_name = 'test_base.py::test_other.py'
    if os.name != 'nt':
        (tmp_path / physical_name).write_text('# Inert source.\n')
    parsed = resolve_collection_argument(tmp_path, physical_name, 0)
    assert parsed.path == base and parsed.parts == ['test_other.py']
    assert parsed.path != tmp_path / physical_name
    intentional = resolve_collection_argument(tmp_path, 'test_base.py::test_example[owned]', 0)
    assert intentional.path == base and intentional.parts == ['test_example']
    assert intentional.parametrization == '[owned]'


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



@pytest.mark.parametrize('name', ['@owned_test.py', '--owned_test.py'])
def test_matrix_formats_literal_option_and_argfile_names(monkeypatch, name):
    monkeypatch.delenv('RAPTOR_TEST_DURATIONS', raising=False)
    files = [Path(name)]
    assert scope.batch_matrix(files)[0]['files'] == './' + name
    assert files == [Path(name)]


@pytest.mark.parametrize('name', ['@owned_test.py', '--owned_test.py'])
def test_tier_outputs_format_arguments_without_mutating_inventory(name):
    files = [Path(name)]
    output = {}
    scope._emit_outputs({'sandbox': {'run': True, 'files': files}},
                        lambda key, value: output.__setitem__(key, value))
    assert output['sandbox_files'] == './' + name
    assert files == [Path(name)]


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


def test_argument_formatting_keeps_original_duration_keys(tmp_path, monkeypatch):
    files = [Path('@heavy_test.py'), Path('one.py'), Path('two.py'), Path('three.py')]
    durations = tmp_path / 'durations.json'
    import json
    durations.write_text(json.dumps({str(path): 100 if path.name.startswith('@') else 1 for path in files}))
    monkeypatch.setenv('RAPTOR_TEST_DURATIONS', str(durations))
    matrix = scope.batch_matrix(files, max_batches=2, target_per_batch=2)
    heavy = next(row for row in matrix if Path('@heavy_test.py') in map(Path, row['files'].split()))
    assert heavy['files'] == './@heavy_test.py'
    assert Counter(Path(name) for row in matrix for name in row['files'].split()) == Counter(files)


def test_pinned_pytest_parser_distinguishes_files_options_and_argfiles(tmp_path, monkeypatch):
    # Argument parsing only: no config/plugins, collection or target imports.
    from _pytest.config.argparsing import Parser

    monkeypatch.chdir(tmp_path)
    (tmp_path / 'owned_test.py').write_text('different_test.py\n')
    (tmp_path / '@owned_test.py').write_text('# Inert selected source.\n')
    parser = Parser(_ispytest=True)
    assert parser.parse(['@owned_test.py']).file_or_dir == ['different_test.py']
    assert parser.parse(['./@owned_test.py']).file_or_dir == ['./@owned_test.py']
    with pytest.raises(pytest.UsageError):
        parser.parse(['--owned_test.py'])
    assert parser.parse(['./--owned_test.py']).file_or_dir == ['./--owned_test.py']


@pytest.mark.parametrize("script", ["test_scope", "test_impact"])
@pytest.mark.parametrize("failure_kind", ["none", "ordinary", "protected"])
def test_scoper_import_restores_callers_path(tmp_path, script, failure_kind):
    import builtins
    import importlib.util

    borrowed = [str(tmp_path / "owned-first"), *sys.path]
    contents = list(borrowed)
    spec = importlib.util.spec_from_file_location("owned_" + script + "_path", SCRIPTS / (script + ".py"))
    module = importlib.util.module_from_spec(spec)
    original_import = builtins.__import__
    failure = (ImportError("owned helper import refusal") if failure_kind == "ordinary"
               else KeyboardInterrupt("owned helper import stop") if failure_kind == "protected" else None)
    seen = []

    def importing(name, *args, **kwargs):
        if name == "codeql_scope":
            seen.append(sys.path[0])
            if failure is not None:
                raise failure
        return original_import(name, *args, **kwargs)

    with patch.object(sys, "path", borrowed), patch.object(builtins, "__import__", importing):
        if failure is None:
            spec.loader.exec_module(module)
            assert Path(module.build_graph.__code__.co_filename).resolve() == SCRIPTS / "codeql_scope.py"
        else:
            with pytest.raises(type(failure)) as caught:
                spec.loader.exec_module(module)
            assert caught.value is failure
        assert seen == [str(SCRIPTS)]
        assert sys.path is borrowed
        assert sys.path == contents


@pytest.mark.parametrize("script", ["test_scope", "test_impact"])
def test_scoper_cli_help_keeps_cold_start_imports_working(tmp_path, script):
    result = subprocess.run([sys.executable, "-B", str(SCRIPTS / (script + ".py")), "--help"],
                            cwd=tmp_path, capture_output=True, text=True, timeout=5)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "usage:" in result.stdout.lower()
