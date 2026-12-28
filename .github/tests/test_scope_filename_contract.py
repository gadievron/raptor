"""Do not silently change selected filenames in whitespace-list CI outputs."""

from collections import Counter
import os
from pathlib import Path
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





_RESERVED_FILENAMES = [
    'core/tests/test_owned[case].py',
    'core/tests/[owned]/test_case.py',
    'core/tests/test_base.py::test_other.py',
    'core/tests/dir::case/test_other.py',
]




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




