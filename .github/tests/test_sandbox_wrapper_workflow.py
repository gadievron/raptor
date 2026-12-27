"""Browser provisioning and failure artifacts follow the tested runner contract."""
import ast
import sys
import json
from pathlib import Path
import re

import pytest


_original_sys_path = sys.path
try:
    sys.path = [str(Path(__file__).resolve().parents[2] / ".github/scripts"), *_original_sys_path]
    import ci_workflow_yaml as workflow_source

    _expected_tool = (Path(__file__).resolve().parents[2] / ".github/scripts" / "ci_workflow_yaml.py").resolve()
    if workflow_source.__file__ is None or Path(workflow_source.__file__).resolve() != _expected_tool:
        raise ImportError("ci_workflow_yaml resolved outside the repository")
    if (workflow_source.__spec__ is None or workflow_source.__spec__.origin is None
            or Path(workflow_source.__spec__.origin).resolve() != _expected_tool):
        raise ImportError("ci_workflow_yaml has a foreign import origin")
finally:
    sys.path = _original_sys_path


def test_browser_job_uses_supported_linux_runner():
    # Keep this scoped source contract stdlib-only.
    workflow = (Path(__file__).resolve().parents[2] / '.github/workflows/sandbox-wrappers.yml').read_text()
    lines = {line.strip() for line in workflow.splitlines()}
    assert 'matrix: ${{ fromJSON(needs.scope.outputs.matrix) }}' in lines
    scope = (Path(__file__).resolve().parents[2] / '.github/scripts/sandbox_wrapper_scope.py').read_text()
    declarations = [node for node in ast.parse(scope).body
                    if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign))
                    and any(isinstance(target, ast.Name) and target.id == 'PLATFORMS'
                            for target in (node.targets if isinstance(node, ast.Assign)
                                           else [node.target]))]
    assert len(declarations) == 1, 'runner policy missing or ambiguous'
    declaration = declarations[0]
    assert (isinstance(declaration, ast.Assign) and len(declaration.targets) == 1
            and isinstance(declaration.value, ast.Dict)), (
        'runner policy must remain a literal dictionary'
    )
    keys = [key.value for key in declaration.value.keys
            if isinstance(key, ast.Constant) and isinstance(key.value, str)]
    assert len(keys) == len(declaration.value.keys) == len(set(keys)), 'ambiguous runner keys'
    assert all(isinstance(value, ast.Constant) and isinstance(value.value, str)
               and value.value for value in declaration.value.values), 'runner names must be literal strings'
    runners = dict(zip(keys, (value.value for value in declaration.value.values)))
    assert runners.get('linux') == 'ubuntu-24.04'
    assert runners.get('darwin') == 'macos-latest'
    assert 'id: contracts' in lines
    assert 'id: native' in lines
    _, separator, upload = workflow.partition('      - name: Retain coverage and native exclusions\n')
    assert separator, 'wrapper report upload step is missing'
    upload_lines = {line.strip() for line in upload.splitlines()}
    assert "if: always() && (steps.contracts.outcome != 'skipped' || steps.native.outcome != 'skipped')" in upload_lines
    assert 'if-no-files-found: error' in upload_lines


def _trigger_matcher(pattern):
    # Only the workflow's current pattern forms. GitHub '*' stops at '/',
    # unlike fnmatch; new forms need review rather than an optimistic match.
    if pattern.endswith('/**'):
        prefix = pattern[:-2]
        assert not set('*?+[]!') & set(prefix), pattern
        return lambda path: path.startswith(prefix)
    if pattern == '*.py':
        return lambda path: '/' not in path and path.endswith('.py')
    assert not set('*?+[]!') & set(pattern), pattern
    return lambda path: path == pattern


@pytest.mark.parametrize('path,pattern,expected', [
    ('entry.py', '*.py', True), ('acceptance/cases.py', '*.py', False),
    ('core/nested/file.py', 'core/**', True), ('core-other/file.py', 'core/**', False),
    ('pytest.ini', 'pytest.ini', True), ('nested/pytest.ini', 'pytest.ini', False),
])
def test_trigger_guard_respects_path_boundaries(path, pattern, expected):
    assert _trigger_matcher(pattern)(path) == expected


@pytest.mark.parametrize('pattern', ['!core/**', '**/*.py', 'core/*', 'docs/[x].py'])
def test_trigger_guard_requires_review_of_new_pattern_forms(pattern):
    with pytest.raises(AssertionError):
        _trigger_matcher(pattern)


def _event_path_patterns(workflow, event):
    """Read the required event's actual YAML list, including shared aliases."""
    try:
        source = workflow_source.load_mapping(workflow)
    except workflow_source.SourceError as exc:
        raise AssertionError('unsupported workflow source') from exc
    events = source.get('on')
    assert isinstance(events, dict), 'missing workflow trigger mapping'
    event_config = events.get(event)
    assert isinstance(event_config, dict), 'missing required event: ' + event
    patterns = event_config.get('paths')
    assert isinstance(patterns, list) and patterns, 'missing or empty path list: ' + event
    assert all(isinstance(pattern, str) for pattern in patterns), 'paths must be literal strings'
    return patterns


def test_registered_automated_cases_and_fixtures_are_covered_by_workflow_triggers():
    root = Path(__file__).resolve().parents[2]
    registry = json.loads((root / '.github/sandbox-wrapper-tests.json').read_text())
    sources = {row['source'] for row in registry['wrappers']}
    collected = {selector.split('::', 1)[0] for row in registry['wrappers']
                 for platform in ('linux', 'darwin')
                 for selector in row.get('contract_platforms', {}).get(platform, row['contracts'])}
    collected.update(selector.split('::', 1)[0] for family in registry['native']
                     for cell in family['platforms'].values() if not cell.get('manual')
                     for selector in (cell.get('tests') or ()))
    required = sources | collected
    for path in collected:
        required.update((parent / 'conftest.py').as_posix() for parent in Path(path).parents)
    workflow = (root / '.github/workflows/sandbox-wrappers.yml').read_text()
    for event in ('pull_request', 'push'):
        patterns = _event_path_patterns(workflow, event)
        # Validate every pattern before matching; an earlier positive match
        # must never hide a later, unsupported exclusion.
        matches = [_trigger_matcher(pattern) for pattern in patterns]
        missing = sorted(path for path in required if not any(match(path) for match in matches))
        assert missing == [], 'registered wrapper inputs cannot trigger acceptance: ' + ', '.join(missing)


@pytest.mark.parametrize("change,accepted", [
    ("format-and-order", True), ("additional-platform", True),
    ("wrong-linux", False), ("wrong-darwin", False),
    ("duplicate-declaration", False), ("computed-declaration", False),
    ("missing-declaration", False),
])
def test_runner_policy_guard_uses_literal_values_not_source_spelling(monkeypatch, change, accepted):
    source = Path(__file__).resolve().parents[2] / '.github/scripts/sandbox_wrapper_scope.py'
    text = source.read_text()
    declaration = next(n for n in ast.parse(text).body if isinstance(n, ast.Assign)
                       and any(isinstance(t, ast.Name) and t.id == 'PLATFORMS' for t in n.targets))
    original = ast.get_source_segment(text, declaration)
    replacements = {
        'format-and-order': 'PLATFORMS = {\n    "darwin": "macos-latest",\n    "linux": "ubuntu-24.04",\n}',
        'additional-platform': "PLATFORMS = {'linux': 'ubuntu-24.04', 'darwin': 'macos-latest', 'owned': 'owned-runner'}",
        'wrong-linux': "PLATFORMS = {'linux': 'ubuntu-latest', 'darwin': 'macos-latest'}",
        'wrong-darwin': "PLATFORMS = {'linux': 'ubuntu-24.04', 'darwin': 'macos-15'}",
        'computed-declaration': "PLATFORMS = dict(linux='ubuntu-24.04', darwin='macos-latest')",
        'missing-declaration': '',
    }
    candidate = (text + '\n' + original + '\n' if change == 'duplicate-declaration'
                 else text.replace(original, replacements[change], 1))
    assert candidate != text
    original_read = Path.read_text

    def read(path, *args, **kwargs):
        return candidate if path == source else original_read(path, *args, **kwargs)

    monkeypatch.setattr(Path, 'read_text', read)
    if accepted:
        test_browser_job_uses_supported_linux_runner()
    else:
        with pytest.raises(AssertionError):
            test_browser_job_uses_supported_linux_runner()


@pytest.mark.parametrize('replacement', [
    "PLATFORMS = {'linux': 'ubuntu-24.04', 'darwin': 'macos-latest', 'linux': 'ubuntu-24.04'}",
    "PLATFORMS = {'linux': forbidden(), 'darwin': 'macos-latest'}",
])
def test_runner_policy_guard_refuses_duplicate_keys_and_computed_values(monkeypatch, replacement):
    source = Path(__file__).resolve().parents[2] / '.github/scripts/sandbox_wrapper_scope.py'
    text = source.read_text()
    declaration = next(n for n in ast.parse(text).body if isinstance(n, ast.Assign)
                       and any(isinstance(t, ast.Name) and t.id == 'PLATFORMS' for t in n.targets))
    candidate = text.replace(ast.get_source_segment(text, declaration), replacement, 1)
    original_read = Path.read_text

    def read(path, *args, **kwargs):
        return candidate if path == source else original_read(path, *args, **kwargs)

    monkeypatch.setattr(Path, 'read_text', read)
    with pytest.raises(AssertionError):
        test_browser_job_uses_supported_linux_runner()


@pytest.mark.parametrize('kind,accepted', [
    ('annotated', False), ('augmented', False), ('plain', False), ('local', True),
])
def test_runner_policy_guard_accounts_for_direct_top_level_rebinding(monkeypatch, kind, accepted):
    source = Path(__file__).resolve().parents[2] / '.github/scripts/sandbox_wrapper_scope.py'
    text = source.read_text()
    suffix = {
        'annotated': "\nPLATFORMS: dict = {'linux': 'ubuntu-latest', 'darwin': 'macos-latest'}\n",
        'augmented': "\nPLATFORMS |= {'linux': 'ubuntu-latest'}\n",
        'plain': "\nPLATFORMS = {'linux': 'ubuntu-latest', 'darwin': 'macos-latest'}\n",
        'local': "\ndef owned_local_policy():\n    PLATFORMS = {'linux': 'unused-owned-runner'}\n    return PLATFORMS\n",
    }[kind]
    original_read = Path.read_text

    def read(path, *args, **kwargs):
        return text + suffix if path == source else original_read(path, *args, **kwargs)

    monkeypatch.setattr(Path, 'read_text', read)
    if accepted:
        test_browser_job_uses_supported_linux_runner()
    else:
        with pytest.raises(AssertionError):
            test_browser_job_uses_supported_linux_runner()


@pytest.mark.parametrize('variant,accepted', [
    ('multiline-flow', True), ('multiline-block', True),
    ('pull-request-replaced-by-unrelated-event', False),
    ('push-filter-missing', False), ('missing-required-path', False),
    ('unknown-pattern-form', False),
])
def test_trigger_coverage_checks_event_ownership_not_physical_list_count(monkeypatch, variant, accepted):
    workflow_path = Path(__file__).resolve().parents[2] / '.github/workflows/sandbox-wrappers.yml'
    original_read = Path.read_text
    text = original_read(workflow_path)
    if variant.startswith('multiline'):
        def reformat(match):
            paths = ast.literal_eval(match[1])
            if variant == 'multiline-flow':
                return '    paths: [\n' + ''.join('      ' + repr(path) + ',\n' for path in paths) + '    ]'
            return '    paths:\n' + '\n'.join('      - ' + repr(path) for path in paths)
        text = re.sub(r'(?m)^    paths: (\[[^\n]*\])$', reformat, text)
    elif variant == 'pull-request-replaced-by-unrelated-event':
        text = text.replace('  pull_request:\n', '  unrelated_event:\n', 1)
    elif variant == 'push-filter-missing':
        push, tail = text.split('  push:\n', 1)
        tail = re.sub(r'(?m)^    paths: \[[^\n]*\]\n', '', tail, count=1)
        text = push + '  push:\n' + tail
    elif variant == 'missing-required-path':
        text = text.replace("'core/**', ", '')
    else:
        text = text.replace("'core/**'", "'**/*.py'")

    def read(path, *args, **kwargs):
        return text if path == workflow_path else original_read(path, *args, **kwargs)

    monkeypatch.setattr(Path, 'read_text', read)
    if accepted:
        test_registered_automated_cases_and_fixtures_are_covered_by_workflow_triggers()
    else:
        with pytest.raises(AssertionError):
            test_registered_automated_cases_and_fixtures_are_covered_by_workflow_triggers()


@pytest.mark.parametrize('event', ['pull_request', 'push'])
@pytest.mark.parametrize('layout', ['quoted-flow', 'plain-flow', 'plain-block', 'shared-alias', 'quoted-keys', 'inline-events'])
def test_event_paths_follow_yaml_values_not_literal_spelling(event, layout):
    expected = ['core/**', '.github/**', '*.py']
    if layout == 'quoted-flow':
        events = "  pull_request:\n    paths: ['core/**', '.github/**', '*.py']\n  push:\n    paths: ['core/**', '.github/**', '*.py']\n"
    elif layout == 'plain-flow':
        events = "  pull_request:\n    paths: [core/**, .github/**, '*.py']\n  push:\n    paths: [core/**, .github/**, '*.py']\n"
    elif layout == 'plain-block':
        body = "    paths:\n      - core/**\n      - .github/**\n      - '*.py'\n"
        events = '  pull_request:\n' + body + '  push:\n' + body
    elif layout == 'shared-alias':
        events = "  pull_request:\n    paths: &inputs ['core/**', '.github/**', '*.py']\n  push:\n    paths: *inputs\n"
    elif layout == 'quoted-keys':
        events = '  "pull_request":\n    "paths": ["core/**", ".github/**", "*.py"]\n  "push":\n    "paths": ["core/**", ".github/**", "*.py"]\n'
    else:
        text = 'on: {pull_request: {paths: ["core/**", ".github/**", "*.py"]}, push: {paths: ["core/**", ".github/**", "*.py"]}}\n'
        assert _event_path_patterns(text, event) == expected
        return
    assert _event_path_patterns('on:\n' + events, event) == expected


@pytest.mark.parametrize('text', [
    'on: {push: {paths: []}}',
    'on: {push: {paths: expression}}',
    'on: {push: {paths: [{unsupported: mapping}]}}',
    'on: {push: {paths: ["core/**"], paths: ["other/**"]}}',
    'on: {push: {paths: ["core/**"]}, push: {paths: ["other/**"]}}',
    'base: &base {paths: ["core/**"]}\non: {push: {<<: *base}}',
    'on: {push: {paths: *missing}}',
])
def test_event_path_reader_refuses_ambiguous_or_nonliteral_lists(text):
    with pytest.raises(AssertionError):
        _event_path_patterns(text, 'push')
