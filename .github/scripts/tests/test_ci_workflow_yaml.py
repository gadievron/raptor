"""The workflow reader accepts YAML layout, not executable YAML semantics."""

import importlib.util
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location('workflow_source_under_test', Path(__file__).parents[1] / 'ci_workflow_yaml.py')
source = importlib.util.module_from_spec(spec)
spec.loader.exec_module(source)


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


@pytest.mark.parametrize('missing', [None, 'pytest', 'pyyaml'])
def test_ci_bootstrap_resolves_both_existing_pins_before_install(tmp_path, missing):
    import json
    import os
    import subprocess
    import sys

    root = Path(__file__).resolve().parents[3]
    workflow = source.load_mapping((root / '.github/workflows/tests.yml').read_text())
    owners = [step for step in workflow['jobs']['ci-lint-tests']['steps']
              if step.get('id') == 'ci_test_deps']
    assert len(owners) == 1
    command = owners[0]['run']
    script = tmp_path / '.github/scripts/ci_tool_requirement.py'
    script.parent.mkdir(parents=True)
    script.write_bytes((root / '.github/scripts/ci_tool_requirement.py').read_bytes())
    pytest_pin = [] if missing == 'pytest' else ['pytest==9.1.1']
    yaml_pin = [] if missing == 'pyyaml' else ['pyyaml==6.0.3']
    (tmp_path / 'pyproject.toml').write_text(
        '[project]\ndependencies = ' + json.dumps(yaml_pin) +
        '\n[dependency-groups]\ntest = ' + json.dumps(pytest_pin + ['pytest-xdist==3.8.0']) + '\nlint = [\"ruff==0.14.0\"]\n')
    tools = tmp_path / 'bin'
    tools.mkdir()
    (tools / 'python3').symlink_to(sys.executable)
    pip = tools / 'pip'
    pip.write_text('#!' + sys.executable + '\nimport json,pathlib,sys\n'
                   'p=pathlib.Path("pip-args.json")\n'
                   'calls=json.loads(p.read_text()) if p.exists() else []\n'
                   'p.write_text(json.dumps(calls + [sys.argv[1:]]))\n')
    pip.chmod(0o700)
    result = subprocess.run(['/usr/bin/bash', '--noprofile', '--norc', '-e', '-o', 'pipefail', '-c', command],
                            cwd=tmp_path, env=dict(os.environ, PATH=str(tools) + os.pathsep + os.defpath),
                            capture_output=True, text=True, timeout=10)
    if missing:
        assert result.returncode != 0
        assert not (tmp_path / 'pip-args.json').exists()
    else:
        assert result.returncode == 0, result.stderr
        calls = json.loads((tmp_path / 'pip-args.json').read_text())
        assert calls[0] == ['install', 'pytest==9.1.1', 'pyyaml==6.0.3']
        assert calls[1:] == [['install', 'pytest-xdist==3.8.0', 'ruff==0.14.0']]
