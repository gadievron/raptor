"""CodeQL allocates analysis runners only when their outputs are needed."""

import ast
import json
from pathlib import Path
import re
import sys

import pytest

from core.testing.module_registry import module_registry_scope


WORKFLOW = Path(__file__).resolve().parents[2] / '.github/workflows/codeql.yml'


with module_registry_scope("ci_workflow_yaml", "compute_filters"):
    _original_sys_path = sys.path
    try:
        sys.path = [str(WORKFLOW.parents[2] / ".github/scripts"), *_original_sys_path]
        import ci_workflow_yaml as workflow_source

        _expected_reader = (WORKFLOW.parents[2] / ".github/scripts/ci_workflow_yaml.py").resolve()
        if (workflow_source.__file__ is None
                or Path(workflow_source.__file__).resolve() != _expected_reader):
            raise ImportError("ci_workflow_yaml resolved outside the repository")
        if (workflow_source.__spec__ is None or workflow_source.__spec__.origin is None
                or Path(workflow_source.__spec__.origin).resolve() != _expected_reader):
            raise ImportError("ci_workflow_yaml has a foreign import origin")

        import compute_filters as filters

        _expected_filters = (WORKFLOW.parents[2] / ".github/scripts/compute_filters.py").resolve()
        if filters.__file__ is None or Path(filters.__file__).resolve() != _expected_filters:
            raise ImportError("compute_filters resolved outside the repository")
        if (filters.__spec__ is None or filters.__spec__.origin is None
                or Path(filters.__spec__.origin).resolve() != _expected_filters):
            raise ImportError("compute_filters has a foreign import origin")
    finally:
        sys.path = _original_sys_path


def _job(name):
    job = workflow_source.load_mapping(WORKFLOW.read_text())['jobs'][name]
    assert isinstance(job, dict), 'literal job required'
    return job


def _step(name, identity):
    steps = _job(name).get('steps')
    assert isinstance(steps, list) and all(isinstance(step, dict) for step in steps)
    matches = [step for step in steps if step.get('id') == identity]
    assert len(matches) == 1, 'missing or ambiguous owner: ' + identity
    return matches[0]


def _condition(name):
    condition = _job(name).get('if')
    assert isinstance(condition, str), f'{name} lacks its job-level output gate'
    return ast.parse(' '.join(condition.split()).replace('||', ' or '), mode='eval').body


def _reference(node):
    if isinstance(node, ast.Name):
        return node.id
    assert isinstance(node, ast.Attribute)
    return _reference(node.value) + '.' + node.attr


def _evaluate(node, values):
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.BoolOp):
        assert isinstance(node.op, ast.Or)
        return any(_evaluate(value, values) for value in node.values)
    if isinstance(node, ast.Compare):
        assert len(node.ops) == 1 and isinstance(node.ops[0], ast.Eq)
        return _evaluate(node.left, values) == _evaluate(node.comparators[0], values)
    return values[_reference(node)]


def _runs(event, force='false', flags=('false', 'false', 'false')):
    values = {'github.event_name': event, 'needs.changes.outputs.force_full': force}
    values.update({f'needs.changes.outputs.codeql_{language}': flag
                   for language, flag in zip(('python', 'cpp', 'actions'), flags)})
    return _evaluate(_condition('analyze'), values)


def test_docs_push_has_no_analysis_runner():
    assert not _runs('push')


@pytest.mark.parametrize('event,force,flags', [
    ('push', 'false', ('true', 'false', 'false')),
    ('push', 'false', ('false', 'true', 'false')),
    ('push', 'false', ('false', 'false', 'true')),
    ('push', 'false', ('true', 'true', 'true')),
    ('push', 'true', ('false', 'false', 'false')),
    ('schedule', 'true', ('false', 'false', 'false')),
    ('workflow_dispatch', 'true', ('false', 'false', 'false')),
    ('pull_request', 'false', ('false', 'false', 'false')),
    ('merge_group', 'false', ('false', 'false', 'false')),
], ids=['python', 'cpp', 'actions', 'unknown-scope', 'forced-push', 'schedule',
        'manual', 'pr-stubs', 'merge-stubs'])
def test_needed_analysis_and_proposed_ref_stubs_keep_runners(event, force, flags):
    assert _runs(event, force, flags)


def test_analysis_and_upload_jobs_share_the_output_gate():
    assert ast.dump(_condition('analyze')) == ast.dump(_condition('upload'))




def _cleanup_script():
    step = _step('analyze', 'overlay_cleanup')
    assert step.get('if') == "steps.gate.outputs.run == 'true' && matrix.language == 'python'"
    script = step.get('run')
    assert isinstance(script, str), 'literal cleanup command required'
    return script




@pytest.mark.parametrize('variant,accepted', [
    ('original', True), ('inline-condition', True), ('literal-condition', True),
    ('flow-jobs', True), ('quoted-labels', True), ('reordered-cleanup', True),
    ('duplicate-cleanup-id', False), ('missing-cleanup-id', False),
    ('wrong-cleanup-condition', False), ('decoy-condition', False),
    ('missing-aggregate-id', False),
])
def test_owned_codeql_fields_keep_semantics_without_layout_contract(tmp_path, monkeypatch, variant, accepted):
    # Self-contained YAML source, not a rewrite of live workflow text.
    condition = "needs.changes.outputs.force_full == 'true' || github.event_name == 'pull_request'"
    cleanup_if = "steps.gate.outputs.run == 'true' && matrix.language == 'python'"
    owner = {'id': 'overlay_cleanup', 'name': 'Free disk space for overlay analysis',
             'if': cleanup_if, 'run': 'echo owned-cleanup\n'}
    jobs = {'analyze': {'if': condition, 'steps': [owner, {'run': 'echo later'}]},
            'codeql-passed': {'steps': [{'id': 'required_status', 'run': 'echo owned-status\n'}]}}
    reader = workflow_source
    # json is valid YAML: exercises flow mappings and quoted keys without another writer dependency.
    if variant == 'duplicate-cleanup-id':
        jobs['analyze']['steps'].append(dict(owner))
    elif variant == 'missing-cleanup-id':
        owner.pop('id')
    elif variant == 'wrong-cleanup-condition':
        owner['if'] = 'true'
    elif variant == 'decoy-condition':
        jobs['analyze'].pop('if')
        jobs['analyze']['env'] = {'EXAMPLE': 'if: >-\n' + condition}
    elif variant == 'missing-aggregate-id':
        jobs['codeql-passed']['steps'][0].pop('id')
    elif variant == 'reordered-cleanup':
        owner = dict(reversed(list(owner.items())))
        jobs['analyze']['steps'][0] = owner
    source = json.dumps({'jobs': jobs})
    if variant not in ('flow-jobs',):
        # Ordinary block YAML with presentation variations. Scalars remain quoted.
        rows = ['jobs:']
        for name, job in jobs.items():
            rows.append('  ' + name + ':')
            if 'if' in job:
                if variant == 'inline-condition':
                    rows.append('    if: ' + json.dumps(job['if']))
                else:
                    rows += ['    if: ' + ('|' if variant == 'literal-condition' else '>-'),
                             '      ' + job['if']]
            if 'env' in job:
                rows.append('    env: ' + json.dumps(job['env']))
            rows.append('    steps:')
            for step in job['steps']:
                for i, (key, value) in enumerate(step.items()):
                    rows.append(('      - ' if i == 0 else '        ') + key + ': ' + json.dumps(value))
        source = '\n'.join(rows) + '\n'
    path = tmp_path / 'codeql.yml'
    assert isinstance(reader.load_mapping(source)['jobs'], dict)
    path.write_text(source)
    monkeypatch.setattr(sys.modules[__name__], 'WORKFLOW', path)
    def verify():
        assert _evaluate(_condition('analyze'), {
            'needs.changes.outputs.force_full': 'false', 'github.event_name': 'pull_request',
        }) is True
        assert _cleanup_script() == 'echo owned-cleanup\n'
        assert _step('codeql-passed', 'required_status')['run'] == 'echo owned-status\n'
    if accepted:
        verify()
    else:
        with pytest.raises((AssertionError, KeyError, ValueError)):
            verify()


def test_test_only_python_diff_skips_extraction():
    result = filters.evaluate(["core/audit/tests/test_scorecard_events.py"])
    assert result == dict.fromkeys(filters.FILTERS, False)


def test_production_python_neighbor_still_scans():
    assert filters.evaluate(["core/audit/scorecard_events.py"])["codeql_python"]


@pytest.mark.parametrize("path", [
    "tests/root_case.py", "test/fixtures/sample.py",
    ".github/tests/test_filters.py", "packages/demo/test_fixtures/input.py",
    ".claude/worktrees/demo/core/code.py", "packages/web/_probe_tls.py",
])
def test_config_excluded_python_sources_skip_extraction(path):
    assert not filters.evaluate([path])["codeql_python"]


@pytest.mark.parametrize("path", [
    "test_source.py", "core/testing/helpers.py", "core/tests_support/input.py",
    "packages/web/_probe_tls_helpers.py",
])
def test_nearby_scanned_sources_keep_extraction(path):
    assert filters.evaluate([path])["codeql_python"]


def test_actual_config_is_recognised():
    expected = [json.loads(line[4:]) for line in filters.CONFIG.read_text().splitlines()
                if line.startswith("  - ")]
    assert expected
    assert filters._ignored_source_patterns() == tuple(expected)


def test_workflow_uses_the_selectors_config_without_overrides():
    root = Path(__file__).resolve().parents[2]
    workflow = (root / ".github/workflows/codeql.yml").read_text()
    block = re.search(r"^      - name: Initialize CodeQL\n(?:(?!      - ).*\n)+",
                      workflow, re.M)
    assert block is not None
    config = re.search(r"^          config-file: (.+)$", block[0], re.M)
    assert config is not None
    assert config[1] == "./" + filters.CONFIG.relative_to(root).as_posix()
    assert not re.search(r"^          config:", block[0], re.M)


def test_mixed_diff_keeps_production_scan():
    assert filters.evaluate(["core/tests/input.py", "core/runtime.py"])["codeql_python"]


@pytest.mark.parametrize("path", [
    ".github/codeql/codeql-config.yml", ".github/codeql/tests/control.py",
    ".github/workflows/codeql.yml", ".github/scripts/ci_push_base.py",
    ".github/scripts/ci_changed_files.py", ".github/scripts/compute_filters.py",
])
def test_metadata_triggers_override_source_exclusions(path):
    assert filters.evaluate([path]) == dict.fromkeys(filters.FILTERS, True)


def test_source_exclusion_keeps_other_language_and_dependency_triggers():
    result = filters.evaluate(["core/tests/fixture.py", "uv.lock", "core/native.c"])
    assert result["codeql_python"] and result["codeql_cpp"]
    assert not result["codeql_actions"]
    # The C/C++ filter remains broad; only Python source admission changes.
    assert filters.evaluate(["core/tests/fixture.c"])["codeql_cpp"]


@pytest.mark.parametrize("text", [
    "name: '\npaths-ignore:\n  - \"**/tests/**\"\n#'\n",
    'paths-ignore: ["**/tests/**"]\n',
    'paths-ignore:\n  - **/tests/**\n',
    'paths-ignore:\n  - null\n',
    'paths-ignore:\n  - "**/tests/**"\nqueries: []\n',
    'paths-ignore:\n  - "**/tests/**"\npaths-ignore:\n  - "other"\n',
    'paths-ignore:\n - "**/tests/**"\n',
    'paths-ignore:\n  - "**broken/**"\n',
    'paths-ignore:\n  - "**/tests/**"\nname: |\n  - "**/core/**"\n',
    'paths-ignore:\n  - "**/tests/**"\n  - "core/[ab]/**"\n',
])
def test_unfamiliar_config_keeps_broad_matching(tmp_path, monkeypatch, text):
    config = tmp_path / "config.yml"
    config.write_text(text)
    monkeypatch.setattr(filters, "CONFIG", config)
    assert filters.evaluate(["core/tests/input.py"])["codeql_python"]


def test_missing_config_keeps_broad_matching(tmp_path, monkeypatch):
    monkeypatch.setattr(filters, "CONFIG", tmp_path / "missing")
    assert filters.evaluate(["core/tests/input.py"])["codeql_python"]


@pytest.mark.parametrize("path,pattern,expected", [
    ("tests/a.py", "**/tests/**", True),
    ("core/sub/tests/deeper/a.py", "**/tests/**", True),
    ("core/tests_support/a.py", "**/tests/**", False),
    ("core/tests/a.py", "core/**/tests/*.py", True),
    ("core/sub/tests/a.py", "core/**/tests/*.py", True),
    ("other/core/tests/a.py", "core/**/tests/*.py", False),
    ("core/sub/tests/a.py", "core/*/tests/*.py", True),
    ("core/sub/deep/tests/a.py", "core/*/tests/*.py", False),
    ("packages/web/_probe_tls.py", "packages/web/_probe_tls.py", True),
    ("packages/web/_probe_tls_helpers.py", "packages/web/_probe_tls.py", False),
])
def test_codeql_glob_segments(path, pattern, expected):
    assert filters._ignored_source(path, pattern) is expected


@pytest.mark.parametrize("separator", [
    "\v", "\f", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029",
], ids=["VT", "FF", "FS", "GS", "RS", "NEL", "LS", "PS"])
def test_changed_file_list_preserves_non_lf_filename_separators(
        tmp_path, monkeypatch, separator):
    production = "core/production" + separator + "tests/changed.py"
    excluded = "core/tests/changed.py"
    listed = tmp_path / "changed.txt"
    listed.write_text(production + "\n" + excluded + "\n", encoding="utf-8")
    monkeypatch.setenv("CHANGED_FILES_LIST", str(listed))
    output = tmp_path / "output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))

    assert filters._read_changed_files() == [production, excluded]
    assert filters.main() == 0
    assert "codeql_python=true" in output.read_text(encoding="utf-8").splitlines()


def test_changed_file_list_keeps_real_test_directory_exclusion(tmp_path, monkeypatch):
    listed = tmp_path / "changed.txt"
    listed.write_text("core/tests/changed.py\n", encoding="utf-8")
    monkeypatch.setenv("CHANGED_FILES_LIST", str(listed))
    output = tmp_path / "output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))

    assert filters._read_changed_files() == ["core/tests/changed.py"]
    assert filters.main() == 0
    assert "codeql_python=false" in output.read_text(encoding="utf-8").splitlines()
