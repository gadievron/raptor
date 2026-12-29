"""Corpus pin dispatch preserves complete ranges and avoids empty runners."""
from pathlib import Path
import re
import sys
from unittest.mock import patch

import pytest

from core.testing.module_registry import module_registry_scope


SCRIPTS = Path(__file__).resolve().parents[1]
with patch.object(sys, 'path', [str(SCRIPTS), *sys.path]):
    with module_registry_scope("corpus_label_scope", "ci_change_scope"):
        import corpus_label_scope as scope


def write(repo, name, text='{}'):
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return name


@pytest.mark.parametrize('name, expected', [
    ('README.md', []), ('docs/architecture.md', []),
    ('core/other.py', []), ('core/tests/test_other.py', []),
    ('core/audit/corpus/labels/a.label.json', ['core/audit/corpus/labels/a.label.json']),
    ('core/audit/corpus/labels/nested/a.label.json', ['core/audit/corpus/labels/nested/a.label.json']),
    ('core/audit/corpus/sources.json', scope.FULL),
    ('core/audit/corpus/lint.py', scope.FULL),
    ('core/audit/corpus/definitions.py', scope.FULL),
    ('.github/workflows/corpus-labels.yml', scope.FULL),
    ('.github/scripts/corpus_label_scope.py', scope.FULL),
    ('.github/scripts/ci_change_scope.py', scope.FULL),
    ('uv.lock', scope.FULL), ('pyproject.toml', scope.FULL),
    ('core/__init__.py', scope.FULL), ('core/audit/__init__.py', scope.FULL),
])
def test_input_families(tmp_path, name, expected):
    assert scope.select(tmp_path, [write(tmp_path, name)]) == expected


@pytest.mark.parametrize('changed', [None, [scope.LABELS + '/deleted.label.json'], ['../escape'], ['/absolute'], ['./README.md'], ['']])
def test_unknown_deleted_or_noncanonical_inputs_keep_full_checks(tmp_path, changed):
    write(tmp_path, 'README.md')
    assert scope.select(tmp_path, changed) == scope.FULL


def test_empty_diff_skips_and_duplicates_do_not_duplicate_work(tmp_path):
    name = write(tmp_path, scope.LABELS + '/one.label.json')
    assert scope.select(tmp_path, []) == []
    assert scope.select(tmp_path, [name, name]) == [name]


def test_large_selection_broadens_without_large_exec_arguments(tmp_path):
    names = [write(tmp_path, scope.LABELS + '/' + 'x' * 180 + str(i) + '.label.json')
             for i in range(200)]
    assert sum(len(name) for name in names) > 32 * 1024
    assert scope.select(tmp_path, names) == scope.FULL


@pytest.mark.parametrize('name', ['docs/deleted.md', 'core/tests/deleted.py'])
def test_unrelated_deletions_do_not_allocate_pin_runner(tmp_path, name):
    assert scope.select(tmp_path, [name]) == []


def test_directory_or_deleted_label_keeps_full_coverage(tmp_path):
    (tmp_path / scope.LABELS).mkdir(parents=True)
    assert scope.select(tmp_path, [scope.LABELS]) == scope.FULL
    assert scope.select(tmp_path, [scope.LABELS + '/gone.label.json']) == scope.FULL












def test_workflow_gates_runner_and_keeps_all_required_owners():
    text = (SCRIPTS.parent / 'workflows/corpus-labels.yml').read_text()
    jobs = dict(re.findall(r'^  ([\w-]+):\n(.*?)(?=^  [\w-]+:|\Z)', text.split('\njobs:\n', 1)[1], re.M | re.S))
    assert set(jobs) == {'schema-lint', 'pin-lint-pr', 'pin-lint-sweep', 'corpus-labels-passed'}
    schema = jobs['schema-lint']
    assert not re.search(r'^    (?:if|needs):', schema, re.M)
    assert 'pins_run: ${{ steps.pin_scope.outputs.pins_run }}' in schema
    assert schema.index('--mode schema') < schema.index('id: pin_scope')
    pr = jobs['pin-lint-pr']
    assert 'needs: schema-lint' in pr
    assert "needs.schema-lint.outputs.pins_run != 'false'" in pr
    assert 'github.event.pull_request.base.sha' in schema and 'github.event.merge_group.base_sha' in schema
    assert 'github.event.pull_request.base.sha' in pr and 'github.event.merge_group.base_sha' in pr
    assert 'corpus_label_scope.py --lint' in pr
    assert 'shell: bash' in pr and '| tee pin-lint.log' in pr
    assert 'origin/main' not in pr and 'CHANGED_FILES' not in pr
    assert 'fetch-depth: 1' in pr
    assert 'sources.json' in pr and 'sources.py' in pr
    assert 'corpus-lint-v2-' in pr
    assert '--tree-search' in jobs['pin-lint-sweep']
    assert 'actions/cache@' not in jobs['pin-lint-sweep']
    assert 'mktemp -d' in jobs['pin-lint-sweep']
    gate = jobs['corpus-labels-passed']
    assert 'if: always()' in gate
    assert 'needs: [schema-lint, pin-lint-pr, pin-lint-sweep]' in gate
    assert "join(needs.*.result, ' ')" in gate




