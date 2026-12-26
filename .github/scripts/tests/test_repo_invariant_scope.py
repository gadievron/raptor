"""Invariant step savings preserve input coverage and fail-open execution gates."""

from pathlib import Path
import sys
from unittest.mock import patch

import pytest

from core.testing.module_registry import module_registry_scope

from core.testing.gitrepo import git_run, init_scratch_repo

SCRIPTS = Path(__file__).resolve().parents[1]
_original_reader_sys_path = sys.path
try:
    sys.path = [str(SCRIPTS), *_original_reader_sys_path]
    import ci_workflow_yaml as workflow_source

    _expected_reader = (SCRIPTS / "ci_workflow_yaml.py").resolve()
    if (workflow_source.__file__ is None
            or Path(workflow_source.__file__).resolve() != _expected_reader):
        raise ImportError("ci_workflow_yaml resolved outside the repository")
    if (workflow_source.__spec__ is None or workflow_source.__spec__.origin is None
            or Path(workflow_source.__spec__.origin).resolve() != _expected_reader):
        raise ImportError("ci_workflow_yaml has a foreign import origin")
finally:
    sys.path = _original_reader_sys_path
with patch.object(sys, 'path', [str(SCRIPTS), *sys.path]), module_registry_scope('repo_invariant_scope') as modules:
    modules.pop('repo_invariant_scope', None)
    import repo_invariant_scope as scope


@pytest.fixture(scope="module", autouse=True)
def _registered_helpers():
    with module_registry_scope('repo_invariant_scope') as modules:
        modules['repo_invariant_scope'] = scope
        yield


def write(repo, name):
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('value = 1\n')
    return name


@pytest.mark.parametrize('name, env, redos', [
    ('README.md', False, False), ('docs/architecture.md', False, False),
    ('LICENSE', False, False), ('docs/environment.md', True, False),
    ('core/reader.py', True, True), ('entry.py', True, True),
    ('core/tests/test_reader.py', True, False),
    ('packages/x/fixtures/reader.py', True, False),
    ('core/scripts/verify.py', True, False),
    ('core/testing/state_isolation.py', True, True),
    ('core/testing_helpers/reader.py', True, True),
    ('core/build/reader.py', True, True),
    ('libexec/wrapper', True, True), ('bin/wrapper', True, False),
    ('.devcontainer/helper.py', True, False), ('.devcontainer/Dockerfile', True, False),
    ('core/config.json', False, True),
    ('core/llm/model_brokers/registry.json', True, True),
    ('core/tests/fixture.txt', False, False),
    ('.github/tests/data/redos_pins.json', True, True),
    ('.github/scripts/check_env_docs.py', True, True),
    ('.github/scripts/runtime_universe.py', True, True),
    ('.github/workflows/lint.yml', True, True),
])
def test_input_families(tmp_path, name, env, redos):
    result = scope.plan(tmp_path, [write(tmp_path, name)])
    assert {key: value for key, value in result.items() if key not in ('canonical_json_run', 'pipeline_run')} == {'env_docs_run': env, 'redos_run': redos}



@pytest.mark.parametrize('name', [
    'conftest.py', 'core/tests/conftest.py', 'pytest.ini', 'pyproject.toml',
    'uv.lock', 'uv.toml', 'requirements-dev.txt', '.gitattributes', '.gitmodules',
    '.gitignore', '.python-version',
])
def test_execution_and_discovery_changes_keep_both_steps(tmp_path, name):
    assert all(scope.plan(tmp_path, [write(tmp_path, name)]).values())


@pytest.mark.parametrize('changed', [None, ['deleted.py'], ['deleted.md'], ['../escape.md'], ['/absolute.md'], ['./README.md']])
def test_unknown_deleted_or_noncanonical_paths_keep_coverage(tmp_path, changed):
    write(tmp_path, 'README.md')
    assert all(scope.plan(tmp_path, changed).values())


def test_directory_change_is_not_empty_coverage(tmp_path):
    (tmp_path / 'new_submodule').mkdir()
    assert all(scope.plan(tmp_path, ['new_submodule']).values())


def test_known_empty_diff_can_skip_both(tmp_path):
    assert not any(scope.plan(tmp_path, []).values())


@pytest.mark.parametrize('which', ['env', 'redos'])
def test_roots_are_derived_and_support_nested_prefixes(tmp_path, monkeypatch, which):
    if which == 'env':
        monkeypatch.setattr(scope.env_docs, 'PY_ROOTS', ['new/nested'])
    else:
        monkeypatch.setattr(scope.runtime, 'RUNTIME_ROOTS', ('new/nested',))
    result = scope.plan(tmp_path, [write(tmp_path, 'new/nested/reader.py')])
    assert {key: value for key, value in result.items() if key not in ('canonical_json_run', 'pipeline_run')} == {'env_docs_run': which == 'env', 'redos_run': which == 'redos'}



def test_scanner_language_extensions_and_scope_share_detection(tmp_path, monkeypatch):
    path = tmp_path / 'core/new_extension.source'
    path.parent.mkdir()
    path.write_text("import os\nos.getenv('RAPTOR_FUTURE_LANGUAGE')\n")
    original = scope.env_docs.source_kind
    monkeypatch.setattr(scope.env_docs, 'source_kind',
                        lambda path: 'python' if path.suffix == '.source' else original(path))
    assert scope.plan(tmp_path, ['core/new_extension.source'])['env_docs_run']
    inventory = scope.env_docs.scan_tree(tmp_path)
    assert 'RAPTOR_FUTURE_LANGUAGE' in inventory.vars


@pytest.mark.parametrize('event', ['pull_request', 'push', 'merge_group'])
def test_event_diff_and_output_append(tmp_path, monkeypatch, event):
    write(tmp_path, 'README.md')
    output = tmp_path / 'outputs'
    output.write_text('previous=value\n')
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('EVENT', event)
    monkeypatch.setenv('BASE_SHA', 'a' * 40)
    monkeypatch.setenv('GITHUB_OUTPUT', str(output))
    calls = []

    def changes(repo, base):
        calls.append((repo, base))
        return ['README.md']

    monkeypatch.setattr(scope, 'changed_paths', changes)
    assert scope.main() == 0
    assert calls == [(tmp_path.resolve(), 'a' * 40)]
    assert output.read_text() == 'previous=value\nenv_docs_run=false\nredos_run=false\ncanonical_json_run=false\npipeline_run=false\n'



@pytest.mark.parametrize('event', ['schedule', 'workflow_dispatch', '', 'future_event'])
def test_deliberate_and_unrecognised_runs_keep_full_checks(tmp_path, monkeypatch, event):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('EVENT', event)
    monkeypatch.setenv('GITHUB_OUTPUT', str(tmp_path / 'outputs'))
    monkeypatch.setattr(scope, 'changed_paths', lambda *args: pytest.fail('must not scope deliberate full runs'))
    assert scope.main() == 0
    assert (tmp_path / 'outputs').read_text() == 'env_docs_run=true\nredos_run=true\ncanonical_json_run=true\npipeline_run=true\n'



def test_real_git_uses_full_push_range_and_both_rename_paths(tmp_path):
    repo = init_scratch_repo(tmp_path)
    write(repo, 'core/reader.py')
    write(repo, 'README.md')
    git_run(repo, 'add', '.')
    git_run(repo, 'commit', '-qm', 'base')
    base = git_run(repo, 'rev-parse', 'HEAD')
    (repo / 'core/reader.py').write_text('value = 2\n')
    git_run(repo, 'commit', '-qam', 'source edit')
    (repo / 'README.md').write_text('documentation edit\n')
    git_run(repo, 'commit', '-qam', 'docs edit')
    changes = scope.changed_paths(repo, base)
    assert 'core/reader.py' in changes
    selected = scope.plan(repo, changes)
    assert all(selected[key] for key in ('env_docs_run', 'redos_run', 'canonical_json_run'))
    assert selected['pipeline_run'] is False
    (repo / 'docs').mkdir()
    git_run(repo, 'mv', 'core/reader.py', 'docs/moved.txt')
    git_run(repo, 'commit', '-qam', 'rename')
    changes = scope.changed_paths(repo, base)
    assert {'core/reader.py', 'docs/moved.txt'} <= set(changes)
    assert all(scope.plan(repo, changes).values())



def test_workflow_gates_only_reviewed_steps_and_preserves_failure_reporting():
    try:
        source = workflow_source.load_mapping((SCRIPTS.parent / 'workflows/lint.yml').read_text())
    except workflow_source.SourceError as exc:
        raise AssertionError('unsupported workflow source') from exc
    jobs = source.get('jobs')
    assert isinstance(jobs, dict), 'workflow jobs missing'
    job = jobs['repo-invariants']
    assert isinstance(job, dict) and 'needs' not in job  # Independent runner queue.
    steps = job.get('steps')
    assert isinstance(steps, list) and all(isinstance(step, dict) for step in steps)

    def by_id(identity):
        selected = [step for step in steps if step.get('id') == identity]
        assert len(selected) == 1, 'missing or ambiguous step: ' + identity
        return selected[0]

    selected = by_id('invariant_scope')
    assert 'github.event.merge_group.base_sha' in selected.get('env', {}).get('BASE_SHA', '')
    assert selected.get('run') == 'python3 .github/scripts/repo_invariant_scope.py'
    env_docs = [step for step in steps if step.get('run') == 'python3 .github/scripts/check_env_docs.py']
    assert len(env_docs) == 1, 'missing or ambiguous env-docs command'
    canonical = [step for step in steps if step.get('run') == 'python3 .github/scripts/check_canonical_json.py']
    assert len(canonical) == 1, 'missing or ambiguous canonical-JSON command'
    pipeline = [step for step in steps if step.get('run') == 'python3 .github/scripts/check_workflow_pipefail.py']
    assert len(pipeline) == 1, 'missing or ambiguous pipeline command'
    pytest_step = by_id('invariant_pytest')
    for step, output in [(env_docs[0], 'env_docs_run'), (canonical[0], 'canonical_json_run'),
                         (pytest_step, 'redos_run'), (pipeline[0], 'pipeline_run'),
                         (by_id('pipeline_yaml'), 'pipeline_run')]:
        condition = step.get('if', '')
        assert "!cancelled()" in condition
        assert "steps.invariant_python.outcome == 'success'" in condition
        assert "steps.invariant_scope.outputs." + output + " != 'false'" in condition
    # A failed checkout leaves Python skipped. A failed install must not start
    # pytest, but failure in an independent detector must not hide its peers.
    python = by_id('invariant_python')
    assert python.get('if') is None
    assert by_id('redos_census').get('if') == (
        "${{ !cancelled() && steps.invariant_pytest.outcome == 'success' }}")
    # Keep every step: duplicate display labels and unnamed steps are legal,
    # and must never erase a detector from the policy check.
    for step in steps:
        run = step.get('run', '')
        assert isinstance(run, str), 'literal run command required'
        if 'python3 .github/scripts/check_' in run:
            condition = step.get('if', '')
            assert "!cancelled()" in condition
            assert step.get('continue-on-error') is None
            if 'check_skip_budget.py' in run:
                assert "steps.redos_census.outcome == 'failure'" in condition
                assert "steps.redos_census.outcome == 'success'" in condition
                assert "--lane redos-census --full" in run
            else:
                assert "steps.invariant_python.outcome == 'success'" in condition
                assert 'success()' not in condition
                if ('check_env_docs.py' not in run and 'check_canonical_json.py' not in run
                        and 'check_workflow_pipefail.py' not in run):
                    assert 'invariant_scope' not in condition
    needs = jobs['lint-passed'].get('needs')
    assert 'repo-invariants' in (needs if isinstance(needs, list) else [needs])


@pytest.mark.parametrize('variant,accepted', [
    ('renamed-labels', True), ('quoted-jobs', True), ('block-needs', True),
    ('safe-duplicate-label', True), ('hidden-failing-duplicate', False), ('unnamed-detector', False),
])
def test_invariant_policy_tracks_steps_not_display_label_dictionary(monkeypatch, variant, accepted):
    path = SCRIPTS.parent / 'workflows/lint.yml'
    original_read = Path.read_text
    source = original_read(path)
    detector = ("      - name: Run miswiring detector against baseline\n"
                "        if: ${{ !cancelled() && steps.invariant_python.outcome == 'success' }}\n"
                "        run: python3 .github/scripts/check_miswiring.py\n")
    assert source.count(detector) == 1
    if variant == 'renamed-labels':
        for name in ('Set up Python', 'Install pytest', 'Run env-var documentation drift check', 'Run ReDoS idiom census'):
            source = source.replace('- name: ' + name + '\n', '- name: Owned ' + name + '\n')
    elif variant == 'quoted-jobs':
        source = source.replace('  repo-invariants:\n', '  "repo-invariants":\n').replace('  lint-passed:\n', '  "lint-passed":\n')
    elif variant == 'block-needs':
        before = '    needs: [ruff-pr, ruff-tree, command-metadata, repo-invariants]'
        assert source.count(before) == 1
        source = source.replace(before, '    needs:\n      - ruff-pr\n      - ruff-tree\n      - command-metadata\n      - repo-invariants')
    elif variant == 'safe-duplicate-label':
        source = source.replace(detector, detector * 2, 1)
    elif variant == 'hidden-failing-duplicate':
        bad = detector.replace('        run:', '        continue-on-error: true\n        run:', 1)
        source = source.replace(detector, bad + detector, 1)
    else:
        bad = ("      - run: python3 .github/scripts/check_owned_source_fixture.py\n"
               "        if: ${{ !cancelled() && steps.invariant_python.outcome == 'success' }}\n"
               "        continue-on-error: true\n")
        source = source.replace(detector, bad + detector, 1)
    assert source != original_read(path)
    monkeypatch.setattr(Path, 'read_text', lambda p, *a, **k: source if p == path else original_read(p, *a, **k))
    if accepted:
        test_workflow_gates_only_reviewed_steps_and_preserves_failure_reporting()
    else:
        with pytest.raises(AssertionError):
            test_workflow_gates_only_reviewed_steps_and_preserves_failure_reporting()


@pytest.mark.parametrize('name', ['README.md', 'docs/guide.md', 'LICENSE'])
def test_known_noncanonical_inputs_do_not_need_a_canonical_scan(tmp_path, name):
    # Missing output means run: mirrors the workflow's != false fallback.
    assert Path(scope.__file__).resolve() == (SCRIPTS / 'repo_invariant_scope.py').resolve()
    assert Path(scope.plan.__code__.co_filename).resolve() == Path(scope.__file__).resolve()
    assert scope.plan(tmp_path, [write(tmp_path, name)]).get('canonical_json_run', True) is False


def test_canonical_input_scope_covers_actual_gate_walk_including_dev_scripts(tmp_path):
    for name in ['core/runtime.py', 'core/scripts/verify.py', 'packages/p/runtime.py',
                 'plugins/hook.py', 'engine/check.py', 'entry.py',
                 'core/tests/fixture.py', 'core/testing/fixture.py']:
        write(tmp_path, name)
    launcher = tmp_path / 'libexec/owned'
    launcher.parent.mkdir()
    launcher.write_text('#!/usr/bin/env python3\nvalue = 1\n')
    with module_registry_scope("check_canonical_json") as modules:
        modules.pop("check_canonical_json", None)
        original_sys_path = sys.path
        try:
            sys.path = [str(SCRIPTS), *original_sys_path]
            import check_canonical_json as gate

            expected_gate = (SCRIPTS / "check_canonical_json.py").resolve()
            if gate.__file__ is None or Path(gate.__file__).resolve() != expected_gate:
                raise ImportError("check_canonical_json resolved outside the repository")
            if (gate.__spec__ is None or gate.__spec__.origin is None
                    or Path(gate.__spec__.origin).resolve() != expected_gate):
                raise ImportError("check_canonical_json has a foreign import origin")
        finally:
            sys.path = original_sys_path
    sources = list(gate.iter_python_files(tmp_path))
    assert tmp_path / 'core/scripts/verify.py' in sources
    assert launcher in sources
    assert tmp_path / 'core/tests/fixture.py' not in sources
    assert tmp_path / 'core/testing/fixture.py' not in sources
    for path in sources:
        assert scope.plan(tmp_path, [path.relative_to(tmp_path).as_posix()]).get('canonical_json_run', True)


@pytest.mark.parametrize('changed', [None, ['deleted.py'], ['../escape.md'], ['/absolute.md']])
def test_uncertain_changes_keep_the_canonical_scan(tmp_path, changed):
    assert scope.plan(tmp_path, changed).get('canonical_json_run', True) is True


@pytest.mark.parametrize('name', ['.github/scripts/check_canonical_json.py',
                                 '.github/scripts/canonical_json_baseline.json',
                                 '.github/scripts/runtime_universe.py', 'pyproject.toml', 'conftest.py'])
def test_canonical_gate_metadata_keeps_the_scan(tmp_path, name):
    assert scope.plan(tmp_path, [write(tmp_path, name)]).get('canonical_json_run', True) is True


@pytest.mark.parametrize('name', ['README.md', 'docs/guide.md', 'core/reader.py',
                                 'packages/p/reader.py', 'core/scripts/verify.py', 'libexec/owned'])
def test_known_nonpipeline_inputs_skip_pipeline_and_its_setup(tmp_path, name):
    assert Path(scope.__file__).resolve() == (SCRIPTS / 'repo_invariant_scope.py').resolve()
    assert Path(scope.plan.__code__.co_filename).resolve() == Path(scope.__file__).resolve()
    # Absent output retains execution, just like the workflow's != false guard.
    assert scope.plan(tmp_path, [write(tmp_path, name)]).get('pipeline_run', True) is False


@pytest.mark.parametrize('name', ['.github/workflows/owned.yml', '.github/actions/owned/action.yml',
                                 '.github/scripts/check_workflow_pipefail.py', '.github/scripts/ci_workflow_yaml.py',
                                 '.github/scripts/ci_tool_requirement.py', 'pyproject.toml', 'uv.lock',
                                 'requirements-ci.txt', 'conftest.py', 'sitecustomize.py'])
def test_pipeline_metadata_and_startup_inputs_keep_execution(tmp_path, name):
    assert scope.plan(tmp_path, [write(tmp_path, name)]).get('pipeline_run', True) is True


def test_pipeline_scope_covers_both_actual_scanned_source_families(tmp_path):
    workflow = tmp_path / '.github/workflows/owned.yml'
    action = tmp_path / '.github/actions/owned/action.yml'
    workflow.parent.mkdir(parents=True)
    action.parent.mkdir(parents=True)
    workflow.write_text('jobs: {owned: {steps: [{name: Owned, run: "false | true"}]}}')
    action.write_text('runs: {using: composite, steps: [{name: Owned, shell: sh, run: "false | true"}]}')
    with module_registry_scope("check_workflow_pipefail") as modules:
        modules.pop("check_workflow_pipefail", None)
        original_sys_path = sys.path
        try:
            sys.path = [str(SCRIPTS), *original_sys_path]
            import check_workflow_pipefail as gate

            expected_gate = (SCRIPTS / "check_workflow_pipefail.py").resolve()
            if gate.__file__ is None or Path(gate.__file__).resolve() != expected_gate:
                raise ImportError("check_workflow_pipefail resolved outside the repository")
            if (gate.__spec__ is None or gate.__spec__.origin is None
                    or Path(gate.__spec__.origin).resolve() != expected_gate):
                raise ImportError("check_workflow_pipefail has a foreign import origin")
        finally:
            sys.path = original_sys_path
    findings = gate.scan_tree(tmp_path)  # Source detection only, no shell execution.
    assert {item.key for item in findings} == {'owned.yml::owned::Owned', 'actions/owned/action.yml::runs::Owned'}
    for path in (workflow, action):
        assert scope.plan(tmp_path, [path.relative_to(tmp_path).as_posix()]).get('pipeline_run', True) is True


@pytest.mark.parametrize('changed', [None, ['deleted.md'], ['../escape.md'], ['/absolute.md']])
def test_pipeline_uncertainty_never_publishes_a_skip(tmp_path, changed):
    assert scope.plan(tmp_path, changed).get('pipeline_run', True) is True


def test_mixed_runtime_and_docs_keep_original_censuses_without_pipeline(tmp_path):
    changed = [write(tmp_path, 'core/reader.py'), write(tmp_path, 'README.md')]
    assert scope.plan(tmp_path, changed) == {
        'env_docs_run': True, 'redos_run': True, 'canonical_json_run': True, 'pipeline_run': False,
    }

