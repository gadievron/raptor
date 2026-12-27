"""Prove Ruff job savings retain changed inputs and conservative fallbacks."""
from __future__ import annotations

import importlib
import json
from pathlib import Path
import sys
from unittest.mock import patch

import pytest

from core.testing.module_registry import fresh_module_tree

SCRIPTS = Path(__file__).resolve().parents[1]
with fresh_module_tree('ruff_scope'):
    with patch.object(sys, 'path', [str(SCRIPTS), *sys.path]):
        scope = importlib.import_module('ruff_scope')
    _expected_helper = SCRIPTS / 'ruff_scope.py'
    if not isinstance(scope.__file__, str) or Path(scope.__file__).resolve() != _expected_helper:
        raise ImportError('Ruff scope helper resolved outside script directory')
    if (scope.__spec__ is None or not isinstance(scope.__spec__.origin, str)
            or Path(scope.__spec__.origin).resolve() != _expected_helper):
        raise ImportError('Ruff scope helper has an unexpected source origin')


@pytest.fixture
def repo(tmp_path):
    (tmp_path / 'pyproject.toml').write_text('''[dependency-groups]
lint = ["ruff==0.15.12"]
[tool.ruff]
target-version = "py312"
''')
    return tmp_path


def write(repo, name, text='value = 1\n'):
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return name


@pytest.mark.parametrize('name', ['docs/guide.md', 'notes.txt', 'data/pins.json', 'engine/rule.yaml', 'code/example.c'])
def test_known_non_ruff_edits_skip_runners(repo, name):
    result = scope.plan(repo, [write(repo, name)], ['pyproject.toml'])
    assert result['mode'] == 'skip'
    assert result['files'] == []


@pytest.mark.parametrize('name', ['module.py', 'types/definition.pyi', 'analysis/book.ipynb', '.github/scripts/helper.py', '.py'])
def test_all_default_python_file_types_are_selected(repo, name):
    assert scope.plan(repo, [write(repo, name)], ['pyproject.toml'])['files'] == [name]


@pytest.mark.parametrize('name', ['pyproject.toml', 'nested/pyproject.toml', 'ruff.toml', 'nested/.ruff.toml',
                                 '.gitignore', 'nested/.ignore', '.gitmodules', '.gitattributes', 'nested/.gitattributes', 'uv.lock', 'uv.toml',
                                 '.github/workflows/lint.yml', '.github/scripts/ruff_scope.py',
                                 '.github/scripts/ci_change_scope.py', '.github/scripts/ci_push_base.py'])
def test_config_and_harness_edits_require_full_tree(repo, name):
    assert scope.plan(repo, [name], ['pyproject.toml'])['files'] == ['.']


@pytest.mark.parametrize('changed', [None, ['deleted.py'], ['deleted.md']])
def test_unknown_history_and_deletions_are_never_empty_coverage(repo, changed):
    assert scope.plan(repo, changed, ['pyproject.toml'])['mode'] == 'full'


@pytest.mark.parametrize('configs', [None, []])
def test_unknown_config_inventory_retains_full_coverage(repo, configs):
    assert scope.plan(repo, [], configs)['mode'] == 'full'


@pytest.mark.parametrize('config', [
    '[tool.ruff]\ninclude = ["*.txt"]\n',
    '[tool.ruff]\nextend-include = ["*.txt"]\n',
    '[tool.ruff]\nextend = "../other.toml"\n',
    '[tool.ruff]\nextension = { txt = "python" }\n',
    '[tool.ruff]\npreview = true\n',
    '[tool.ruff.lint]\npreview = true\n',
    'not valid toml',
])
def test_custom_or_unreadable_discovery_cannot_suppress_lint(repo, config):
    root = repo / 'pyproject.toml'
    root.write_text('[dependency-groups]\nlint = ["ruff==0.15.12"]\n' + config)
    assert scope.plan(repo, [write(repo, 'notes.txt')], ['pyproject.toml'])['mode'] == 'full'


@pytest.mark.parametrize('name', ['ruff.toml', '.ruff.toml', 'subproject/pyproject.toml'])
def test_existing_alternate_and_nested_configs_keep_full_discovery(repo, name):
    write(repo, name, '[tool.ruff]\n')
    assert scope.plan(repo, [write(repo, 'notes.txt')], ['pyproject.toml', name])['mode'] == 'full'


def test_unrelated_nested_project_metadata_does_not_expand_discovery(repo):
    nested = write(repo, 'subproject/pyproject.toml', '[project]\nname = "owned"\n')
    assert scope.plan(repo, [write(repo, 'notes.txt')], ['pyproject.toml', nested])['mode'] == 'skip'


def test_tool_upgrade_cannot_silently_inherit_old_discovery_assumptions(repo):
    path = repo / 'pyproject.toml'
    path.write_text(path.read_text().replace('0.15.12', '999.0.0'))
    assert scope.plan(repo, [write(repo, 'notes.txt')], ['pyproject.toml'])['mode'] == 'full'


def test_symlink_cannot_hide_python_inputs_behind_a_different_extension(repo):
    write(repo, 'source.py')
    (repo / 'link.txt').symlink_to('source.py')
    assert scope.plan(repo, ['link.txt'], ['pyproject.toml'])['mode'] == 'full'












def test_ruff_jobs_depend_on_existing_scope_without_new_runner_job():
    """Check the owned Ruff jobs, not unrelated workflow population."""
    import re

    workflow = (SCRIPTS.parent / 'workflows/lint.yml').read_text()

    def job(name):
        parts = workflow.split(f'\n  {name}:\n', 1)
        assert len(parts) == 2, f'missing Ruff owner job: {name}'
        body = re.split(r'\n  [A-Za-z_][A-Za-z0-9_-]*:\n', parts[1], maxsplit=1)[0]
        return '\n'.join(line for line in body.splitlines() if not line.lstrip().startswith('#'))

    producer = job('command-metadata')
    assert 'ruff_run: ${{ steps.ruff_scope.outputs.ruff_run }}' in producer
    for name in ('ruff-pr', 'ruff-tree'):
        assert 'needs.command-metadata.outputs.ruff_run' in job(name)
    assert 'xargs -0 -r ruff check --output-format=github --' in job('ruff-pr')
    assert 'CHANGED_FILES:' not in workflow
    assert 'steps.changed.outputs.files' not in workflow
    for name in ('ruff-pr', 'command-metadata'):
        assert 'python3 .github/scripts/ruff_scope.py' in job(name)
        assert 'github.event.merge_group.base_sha' in job(name)


@pytest.mark.parametrize('text', [
    '[tool]\nruff = "unknown"\n',
    '[tool.ruff]\nlint = "unknown"\n',
    '[dependency-groups]\nlint = "unknown"\n',
])
def test_unrecognised_config_shapes_keep_full_linting(repo, text):
    (repo / 'pyproject.toml').write_text(text)
    assert scope.plan(repo, [write(repo, 'notes.txt')], ['pyproject.toml'])['mode'] == 'full'





@pytest.mark.parametrize('extra', ['ruff-lsp==0.0.62', 'mypy==2.4.0'])
@pytest.mark.parametrize('name', ['module.py', 'docs/guide.md'])
def test_scope_uses_exact_ruff_requirement_not_tool_name_prefix(repo, extra, name):
    root = repo / 'pyproject.toml'
    root.write_text(root.read_text().replace('"ruff==0.15.12"', '"ruff==0.15.12", ' + json.dumps(extra)))
    result = scope.plan(repo, [write(repo, name)], ['pyproject.toml'])
    assert result['mode'] == ('files' if name.endswith('.py') else 'skip')
    assert result['files'] == ([name] if name.endswith('.py') else [])


def test_indirect_ruff_constraints_keep_conservative_full_discovery(repo):
    (repo / 'pyproject.toml').write_text('''[dependency-groups]
lint = ["ruff==0.15.12", { include-group = "shared" }]
shared = ["ruff==999.0.0"]
[tool.ruff]
target-version = "py312"
''')
    assert scope.plan(repo, [write(repo, 'docs/guide.md')], ['pyproject.toml'])['mode'] == 'full'


def test_unrelated_job_and_base_reference_do_not_change_ruff_contract(tmp_path, monkeypatch):
    workflow = (SCRIPTS.parent / 'workflows/lint.yml').read_text()
    workflow += '''
  unrelated-advisory:
    runs-on: ubuntu-latest
    if: false
    steps:
      - env:
          BASE_SHA: ${{ github.event.merge_group.base_sha }}
        run: echo inert source fixture
'''
    scripts = tmp_path / '.github/scripts'
    scripts.mkdir(parents=True)
    target = tmp_path / '.github/workflows/lint.yml'
    target.parent.mkdir()
    target.write_text(workflow)
    monkeypatch.setitem(globals(), 'SCRIPTS', scripts)
    test_ruff_jobs_depend_on_existing_scope_without_new_runner_job()



def test_requirement_reader_changes_keep_full_discovery(repo):
    name = write(repo, '.github/scripts/ci_tool_requirement.py', '# inert changed source\n')
    assert scope.plan(repo, [name], ['pyproject.toml'])['mode'] == 'full'
