"""The workflow reader accepts YAML layout, not executable YAML semantics."""

import sys
from unittest.mock import patch as _yaml_import_path

from core.testing.module_registry import fresh_module_tree
from pathlib import Path

import pytest

_YAML_HELPER = Path(__file__).resolve().parents[1] / 'ci_workflow_yaml.py'
with fresh_module_tree('ci_workflow_yaml'):
    with _yaml_import_path.object(sys, 'path', [str(_YAML_HELPER.parent), *sys.path]):
        import ci_workflow_yaml as source
    if source.__file__ is None or Path(source.__file__).resolve() != _YAML_HELPER.resolve():
        raise ImportError('Workflow reader belongs to a different source tree')
    if (source.__spec__ is None or source.__spec__.origin is None
            or Path(source.__spec__.origin).resolve() != _YAML_HELPER.resolve()):
        raise ImportError('Workflow reader has a foreign import origin')


def test_plain_scalars_do_not_use_yaml_11_boolean_or_numeric_resolution():
    assert source.load_mapping('on: push\nfalse: 12\nempty: null\n') == {
        'on': 'push', 'false': '12', 'empty': 'null',
    }


@pytest.mark.parametrize('text', [
    'jobs: {owned: {steps: [{with: {path: "owned # literal", key: "a:b"}}]}}',
    'jobs:\n  owned:\n    steps:\n      - "with":\n          "path": "owned # literal"\n          "key": "a:b"\n',
    'jobs:\n  owned:\n    steps:\n      - with:\n            path: "owned # literal"\n            key: "a:b"\n',
])
def test_layout_and_quoted_values_are_not_source_order_contracts(text):
    assert source.step_scopes(text) == [[{'with': {'path': 'owned # literal', 'key': 'a:b'}}]]


def test_aliases_and_block_scripts_preserve_data_and_job_ownership():
    text = '''jobs:
  first:
    steps:
      - with: &inputs {path: owned, key: exact}
      - with: *inputs
        run: |
          # with: is script data
          echo inert
  second:
    steps: [{run: echo separate}]
'''
    first, second = source.step_scopes(text)
    assert first[0]['with'] == first[1]['with'] == {'path': 'owned', 'key': 'exact'}
    assert first[1]['run'] == '# with: is script data\necho inert\n'
    assert second == [{'run': 'echo separate'}]


@pytest.mark.parametrize('text', [
    'jobs: {}\njobs: {}',
    'jobs: {owned: {steps: [], steps: []}}',
    'runs: {steps: [{with: {key: first, key: second}}]}',
    'a: &base {key: value}\nb: {<<: *base}',
    'a: &loop [*loop]',
    'a: &loop {again: *loop}',
    'a: !!python/name:builtins.str value',
    'a: !unknown value',
    '? [complex, key]\n: value',
    '[]',
    'a: first\n---\na: second',
    'a: [unterminated',
])
def test_ambiguous_or_executable_yaml_is_refused(text):
    with pytest.raises(source.SourceError):
        source.load_mapping(text)


@pytest.mark.parametrize('text', [
    'jobs: expression', 'runs: expression', 'jobs: {owned: expression}',
    'runs: {steps: expression}', 'runs: {steps: [expression]}',
    'runs: {steps: [{with: expression}]}', 'runs: {steps: [{env: expression}]}',
])
def test_unsupported_steps_cannot_be_silently_treated_as_clean(text):
    with pytest.raises(source.SourceError):
        source.step_scopes(text)


def test_application_constructor_mutation_does_not_change_source_semantics(monkeypatch):
    calls = []
    monkeypatch.setattr(source.yaml.BaseLoader, 'yaml_constructors', {
        'tag:yaml.org,2002:str': lambda *args: calls.append(args),
    })
    assert source.load_mapping('on: false') == {'on': 'false'}
    assert calls == []


def test_protected_interruption_is_not_normalized(monkeypatch):
    def interrupted(*args, **kwargs):
        raise KeyboardInterrupt
    monkeypatch.setattr(source.yaml, 'load', interrupted)
    with pytest.raises(KeyboardInterrupt):
        source.load_mapping('owned: value')




def test_bulk_selection_reader_uses_the_callers_root_and_order(tmp_path):
    scripts = tmp_path / '.github/scripts'
    scripts.mkdir(parents=True)
    fast = scripts / 'fast_unit_deselections.sh'
    fast.write_text('key_deselect=()\nfor file in $TEST_FILES; do\n  if [ "$file" = owned/test_one.py ]; then\n    key_deselect=(\n      "--deselect=owned/test_one.py::test_two"\n    )\n    break\n  fi\ndone\n')
    body = 'source .github/scripts/fast_unit_deselections.sh\npython -m pytest "${key_deselect[@]}"\n'
    assert source.bulk_selection_source(tmp_path, body) == fast.read_text() + 'python -m pytest "${key_deselect[@]}"\n'
    fast.write_text('key_deselect=()\n')
    assert source.bulk_selection_source(tmp_path, body).startswith('key_deselect=()\npython')
    nightly = scripts / 'shuffled_fast_deselections.sh'
    nightly.write_text('nightly_deselect=(\n  "--deselect=owned/test_two.py"\n  "--deselect=owned/test_one.py"\n  "--deselect=owned/test_two.py"\n)\n')
    command = 'source .github/scripts/shuffled_fast_deselections.sh\npython -m pytest \\\n  "${nightly_deselect[@]}" \\\n  owned\n'
    assert source.bulk_selection_source(tmp_path, command) == 'python -m pytest \\\n  "--deselect=owned/test_two.py" \\\n  "--deselect=owned/test_one.py" \\\n  "--deselect=owned/test_two.py" \\\n  owned\n'


@pytest.mark.parametrize('data', [
    'python -m pytest owned\n',
    'key_deselect=("--deselect=$(touch owned)")\n',
    'key_deselect=("--deselect=`id`")\n',
    'source another.sh\n',
    'key_deselect=() > owned\n',
    'key_deselect=(\n',
    'for file in $TEST_FILES; do\nkey_deselect=()\n',
])
def test_bulk_selection_reader_refuses_executable_or_incomplete_declarations(tmp_path, data):
    scripts = tmp_path / '.github/scripts'
    scripts.mkdir(parents=True)
    (scripts / 'fast_unit_deselections.sh').write_text(data)
    with pytest.raises(source.SourceError):
        source.bulk_selection_source(tmp_path, 'source .github/scripts/fast_unit_deselections.sh\n')


def test_bulk_selection_reader_refuses_missing_foreign_or_ambiguous_source(tmp_path):
    scripts = tmp_path / '.github/scripts'
    scripts.mkdir(parents=True)
    marker = 'source .github/scripts/fast_unit_deselections.sh\n'
    with pytest.raises(FileNotFoundError):
        source.bulk_selection_source(tmp_path, marker)
    foreign = tmp_path / 'foreign.sh'
    foreign.write_text('key_deselect=()\n')
    (scripts / 'fast_unit_deselections.sh').symlink_to(foreign)
    with pytest.raises(source.SourceError):
        source.bulk_selection_source(tmp_path, marker)
    with pytest.raises(source.SourceError):
        source.bulk_selection_source(tmp_path, marker + marker)
    assert source.bulk_selection_source(tmp_path, 'echo literal\n') == 'echo literal\n'


@pytest.mark.parametrize('body', [
    '# source .github/scripts/fast_unit_deselections.sh\n',
    'echo "source .github/scripts/fast_unit_deselections.sh\n"\n',
    "cat <<'DATA'\nsource .github/scripts/fast_unit_deselections.sh\nDATA\n",
    "text='\nsource .github/scripts/fast_unit_deselections.sh\n'\n",
])
def test_bulk_selection_reader_never_credits_comment_or_embedded_source(tmp_path, body):
    scripts = tmp_path / '.github/scripts'
    scripts.mkdir(parents=True)
    (scripts / 'fast_unit_deselections.sh').write_text('key_deselect=()\n')
    with pytest.raises(source.SourceError):
        source.bulk_selection_source(tmp_path, body)


def test_expanded_job_steps_reuse_only_the_recent_literal_inputs(tmp_path, monkeypatch):
    first = (
        f'# {tmp_path.name}\n'
        'jobs:\n'
        '  a: {steps: [{run: first}]}\n'
        '  b: {steps: [{run: other}]}\n'
    )
    second = first.replace('first', 'second')
    parsed = []
    read = source.load_mapping

    def counted(text):
        parsed.append(text)
        return read(text)

    monkeypatch.setattr(source, 'load_mapping', counted)
    for _ in range(2):
        assert source.expanded_job_steps(tmp_path, first, 'a') == [{'run': 'first'}]
        assert source.expanded_job_steps(tmp_path, first, 'b') == [{'run': 'other'}]
    assert parsed == [first, first]
    assert source.expanded_job_steps(tmp_path, second, 'a') == [{'run': 'second'}]
    assert source.expanded_job_steps(tmp_path, first, 'a') == [{'run': 'first'}]
    assert parsed == [first, first, second, first]


def test_expanded_job_steps_do_not_cache_includes_or_mutations(tmp_path):
    text = (
        'jobs:\n  main:\n    steps:\n'
        '      - env: &labels {NAME: original}\n'
        '        run: |\n          source .github/scripts/fast_unit_deselections.sh\n'
        '      - env: *labels\n'
    )
    one, two = tmp_path / 'one', tmp_path / 'two'
    for root, name in ((one, 'one'), (two, 'two')):
        scripts = root / '.github/scripts'
        scripts.mkdir(parents=True)
        (scripts / 'fast_unit_deselections.sh').write_text(name + '_deselect=()\n')

    left = source.expanded_job_steps(one, text, 'main')
    assert left[0]['run'] == 'one_deselect=()\n'
    assert left[0]['env'] is left[1]['env']
    left[1]['env']['NAME'] = 'edited'
    left.pop()
    right = source.expanded_job_steps(two, text, 'main')
    assert len(right) == 2 and right[0]['env'] is right[1]['env']
    assert right[0]['env']['NAME'] == 'original'
    assert right[0]['run'] == 'two_deselect=()\n'

    include = one / '.github/scripts/fast_unit_deselections.sh'
    include.write_text('broken declaration\n')
    with pytest.raises(source.SourceError):
        source.expanded_job_steps(one, text, 'main')
    include.unlink()
    with pytest.raises(FileNotFoundError):
        source.expanded_job_steps(one, text, 'main')
    include.write_text('restored_deselect=()\n')
    assert source.expanded_job_steps(one, text, 'main')[0]['run'] == 'restored_deselect=()\n'


def test_expanded_job_steps_propagate_parse_errors_and_interrupts(tmp_path, monkeypatch):
    text = f'# {tmp_path.name}\njobs: {{main: {{steps: []}}}}\n'
    stop = KeyboardInterrupt()

    def interrupt(*args, **kwargs):
        raise stop

    with monkeypatch.context() as change:
        change.setattr(source.yaml, 'load', interrupt)
        with pytest.raises(KeyboardInterrupt) as caught:
            source.expanded_job_steps(tmp_path, text, 'main')
        assert caught.value is stop
    assert source.expanded_job_steps(tmp_path, text, 'main') == []
    with pytest.raises(source.SourceError):
        source.expanded_job_steps(tmp_path, text + 'jobs: {}\n', 'main')
    with pytest.raises(KeyError):
        source.expanded_job_steps(tmp_path, text, 'missing')
