"""The SCA PR gate compares the tested merge with its immutable base tree."""
from pathlib import Path
import json
import os
import subprocess
import sys

import pytest

from core.testing.gitrepo import git_run, init_scratch_repo

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / '.github/workflows/sca-pr-gate.yml'


_original_sys_path = sys.path
try:
    sys.path = [str(ROOT / ".github/scripts"), *_original_sys_path]
    import ci_workflow_yaml as _YAML

    _expected_reader = (ROOT / ".github/scripts/ci_workflow_yaml.py").resolve()
    if (_YAML.__file__ is None
            or Path(_YAML.__file__).resolve() != _expected_reader):
        raise ImportError("ci_workflow_yaml resolved outside the repository")
    if (_YAML.__spec__ is None or _YAML.__spec__.origin is None
            or Path(_YAML.__spec__.origin).resolve() != _expected_reader):
        raise ImportError("ci_workflow_yaml has a foreign import origin")
finally:
    sys.path = _original_sys_path


def workflow_steps():
    items = _YAML.load_mapping(WORKFLOW.read_text())['jobs']['diff'].get('steps')
    assert isinstance(items, list) and all(isinstance(item, dict) for item in items)
    return items


def step(identity):
    matches = [item for item in workflow_steps() if item.get('id') == identity]
    assert len(matches) == 1, 'missing or ambiguous owner: ' + identity
    return matches[0]


def run_script(item):
    run = item.get('run')
    assert isinstance(run, str), 'literal run field required'
    return run


def baseline_step():
    return step('base_scan')


def scanner(label):
    return f'''#!{sys.executable}
import json, os, pathlib, sys
root = pathlib.Path(sys.argv[1])
pathlib.Path(os.environ['SCAN_RECORD']).write_text(json.dumps({{
    'scanner': {label!r}, 'content': (root / 'package.json').read_text(),
    'args': sys.argv[1:], 'tree': str(root),
}}))
raise SystemExit(int(os.environ['SCAN_EXIT']))
'''


def write(repo, name, content):
    target = repo / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content)
    return target


@pytest.fixture(scope='module')
def history_cache():
    # Shuffle may interleave parameter groups. Keep both immutable fixture
    # histories instead of rebuilding one whenever pytest switches groups.
    return {}


@pytest.fixture(params=['main', 'release/v1'])
def history(tmp_path_factory, request, history_cache):
    if request.param in history_cache:
        return history_cache[request.param]
    source = init_scratch_repo(tmp_path_factory.mktemp('sca-history'))
    write(source, 'package.json', 'old')
    tool = write(source, 'bin/raptor-sca', scanner('base-tool'))
    tool.chmod(0o755)
    git_run(source, 'add', '.')
    git_run(source, 'commit', '-qm', 'initial')
    write(source, 'package.json', 'base')
    git_run(source, 'add', '.')
    git_run(source, 'commit', '-qm', 'base')
    base = git_run(source, 'rev-parse', 'HEAD')
    if request.param != 'main':
        git_run(source, 'checkout', '-qb', request.param)
    git_run(source, 'checkout', '-qb', 'feature')
    write(source, 'package.json', 'PR')
    write(source, 'bin/raptor-sca', scanner('merge-tool'))
    git_run(source, 'add', '.')
    git_run(source, 'commit', '-qm', 'feature')
    git_run(source, 'checkout', '-q', request.param)
    git_run(source, 'merge', '--no-ff', '-qm', 'merge', 'feature')
    merge = git_run(source, 'rev-parse', 'HEAD')
    git_run(source, 'branch', 'tested-merge')
    git_run(source, 'checkout', '-q', 'main')
    write(source, 'package.json', 'newer-main')
    git_run(source, 'add', '.')
    git_run(source, 'commit', '-qm', 'main advances')
    history_cache[request.param] = source, base, merge
    return history_cache[request.param]


def checkout(history, tmp_path, *, depth=2, branch='tested-merge'):
    source, _, _ = history
    repo = tmp_path / 'checkout'
    git_run(source, 'clone', '--quiet', '--depth', str(depth), '--branch', branch,
            source.as_uri(), str(repo))
    return repo


def run_baseline(repo, tmp_path, *, status=0):
    runner_temp = tmp_path / 'runner temp with spaces'
    runner_temp.mkdir()
    record = tmp_path / 'scan.json'
    env = dict(os.environ, RUNNER_TEMP=str(runner_temp), SCAN_RECORD=str(record),
               SCAN_EXIT=str(status), HOME=str(tmp_path),
               GIT_CONFIG_GLOBAL='/dev/null', GIT_CONFIG_SYSTEM='/dev/null')
    for name in ('GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_COMMON_DIR'):
        env.pop(name, None)
    result = subprocess.run(
        ['/bin/bash', '--noprofile', '--norc', '-eo', 'pipefail', '-c',
         run_script(baseline_step())], cwd=repo, env=env, capture_output=True,
        text=True, timeout=10,
    )
    assert list(runner_temp.iterdir()) == [], result.stderr
    return result, record


@pytest.mark.parametrize('status', [0, 2, 130])
def test_shallow_merge_uses_exact_base_and_cleans_worktree(history, tmp_path, status):
    repo = checkout(history, tmp_path)
    _, base, merge = history
    assert git_run(repo, 'rev-list', '--count', 'HEAD') == '3'
    # Make the moving main ref available too: selecting it must still be wrong.
    git_run(repo, 'fetch', '--quiet', '--depth=1', 'origin',
            'main:refs/remotes/origin/main')
    before = git_run(repo, 'worktree', 'list', '--porcelain')
    refs = git_run(repo, 'show-ref')
    result, record = run_baseline(repo, tmp_path, status=status)
    assert result.returncode == status, result.stdout + result.stderr
    observed = json.loads(record.read_text())
    assert observed['content'] == 'base'
    assert observed['scanner'] == 'merge-tool'  # Both scans use the PR's tool.
    assert observed['args'][1:] == ['--out', '/tmp/sca-base', '--no-image-scanning']
    assert not Path(observed['tree']).exists()
    assert git_run(repo, 'rev-parse', 'HEAD') == merge
    assert git_run(repo, 'rev-parse', 'HEAD^1') == base
    assert git_run(repo, 'show-ref') == refs
    assert git_run(repo, 'worktree', 'list', '--porcelain') == before
    assert (repo / 'package.json').read_text() == 'PR'


@pytest.mark.parametrize('depth,branch', [(1, 'tested-merge'), (2, 'feature')])
def test_missing_merge_parents_refuse_before_scanning(history, tmp_path, depth, branch):
    repo = checkout(history, tmp_path, depth=depth, branch=branch)
    before = git_run(repo, 'worktree', 'list', '--porcelain')
    result, record = run_baseline(repo, tmp_path)
    assert result.returncode != 0
    assert not record.exists()
    assert git_run(repo, 'worktree', 'list', '--porcelain') == before


def test_workflow_keeps_merge_checkout_and_shallow_history():
    checkouts = [item for item in workflow_steps()
                 if isinstance(item.get('uses'), str) and item['uses'].startswith('actions/checkout@')]
    assert len(checkouts) == 1
    options = checkouts[0].get('with')
    assert isinstance(options, dict)
    assert options.get('fetch-depth') == '2'
    assert 'ref' not in options
    assert options.get('persist-credentials') == 'false'
    item = baseline_step()
    assert item.get('shell') == 'bash'
    script = run_script(item)
    assert 'git fetch' not in script
    assert script.index('trap cleanup_baseline EXIT') < script.index('git worktree add')


@pytest.mark.parametrize('existing', [False, True])
@pytest.mark.parametrize('failure', ['', 'list', 'post'])
def test_comment_file_handoff_preserves_body_and_nonfatal_failures(tmp_path, existing, failure):
    # Exceeds Linux's single-argument limit; no live GitHub request is made.
    report = ('finding with spaces and unicode \u03bb\n' * 6000) + 'last line\n'
    diff = write(tmp_path, 'sca-diff.md', report)
    runner_temp = tmp_path / 'runner temp'
    runner_temp.mkdir()
    output = write(tmp_path, 'github-output', '')
    calls = tmp_path / 'gh-calls.jsonl'
    gh = write(tmp_path, 'tools/gh', f'''#!{sys.executable}
import json, os, pathlib, sys
args = sys.argv[1:]
assert max(map(len, args)) < 4096, 'report must not travel through argv'
with pathlib.Path(os.environ['GH_CALLS']).open('a') as stream:
    stream.write(json.dumps(args) + '\\n')
if '--paginate' in args:
    if os.environ['GH_FAILURE'] == 'list':
        raise SystemExit(1)
    if os.environ['GH_EXISTING'] == '1':
        print('123')
else:
    if '-F' in args:
        field = args[args.index('-F') + 1]
        assert field.startswith('body=@')
        path = field.removeprefix('body=@')
    else:
        assert '--body-file' in args
        path = args[args.index('--body-file') + 1]
    expected = '<!-- raptor-sca-pr-gate -->\\n\\n' + pathlib.Path(os.environ['GH_REPORT']).read_text()
    assert pathlib.Path(path).read_text() == expected
    pathlib.Path(os.environ['GH_BODY_CHECKED']).touch()
    if os.environ['GH_FAILURE'] == 'post':
        raise SystemExit(1)
''')
    gh.chmod(0o755)
    body_checked = tmp_path / 'body-checked'
    comment = step('comment')
    assert comment.get('continue-on-error') == 'true'
    # Relocate only the fixed report fixture; execute the actual shell block.
    script = run_script(comment).replace('/tmp/sca-diff.md', '"$GH_REPORT"')
    env = dict(os.environ, PATH=str(gh.parent) + os.pathsep + os.environ['PATH'],
               RUNNER_TEMP=str(runner_temp), GITHUB_OUTPUT=str(output),
               REPO='fixture/owned', PR='42', GH_CALLS=str(calls),
               GH_FAILURE=failure, GH_EXISTING=str(int(existing)),
               GH_REPORT=str(diff), GH_BODY_CHECKED=str(body_checked))
    result = subprocess.run(
        ['/bin/bash', '--noprofile', '--norc', '-eo', 'pipefail', '-c', script],
        env=env, cwd=tmp_path, capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert output.read_text() == f"posted={str(not failure).lower()}\n"
    assert body_checked.exists() == (failure != 'list')
    assert list(runner_temp.iterdir()) == []
    invocations = [json.loads(line) for line in calls.read_text().splitlines()]
    assert len(invocations) == (1 if failure == 'list' else 2)
    assert '--paginate' in invocations[0] and '--slurp' in invocations[0]
    assert 'github-actions[bot]' in invocations[0][-1]
    if failure != 'list':
        if existing:
            assert invocations[1][:3] == ['api', '-X', 'PATCH']
            assert invocations[1][3] == '/repos/fixture/owned/issues/comments/123'
        else:
            assert invocations[1][:3] == ['pr', 'comment', '42']


@pytest.mark.parametrize('variant,accepted', [
    ('flow-jobs', True), ('renamed-label', True), ('missing-base', False),
    ('duplicate-base', False), ('checkout-env-decoy', False),
    ('checkout-ref-override', False), ('checkout-credentials', False),
    ('missing-cleanup-trap', False),
])
def test_owned_sca_baseline_fields_preserve_checkout_and_cleanup_contract(tmp_path, monkeypatch, variant, accepted):
    reader = _YAML
    source = reader.load_mapping(WORKFLOW.read_text())
    items = source['jobs']['diff']['steps']
    base = next(item for item in items if item.get('id') == 'base_scan')
    base['id'] = 'base_scan'
    checkout = next(item for item in items if str(item.get('uses', '')).startswith('actions/checkout@'))
    if variant == 'renamed-label':
        base['name'] = 'Original base analysis'
    elif variant == 'missing-base':
        base.pop('id')
    elif variant == 'duplicate-base':
        items.append(dict(base))
    elif variant == 'checkout-env-decoy':
        checkout.setdefault('env', {})['fetch-depth'] = checkout['with'].pop('fetch-depth')
    elif variant == 'checkout-ref-override':
        checkout['with']['ref'] = 'main'
    elif variant == 'checkout-credentials':
        checkout['with']['persist-credentials'] = 'true'
    elif variant == 'missing-cleanup-trap':
        base['run'] = base['run'].replace('trap cleanup_baseline EXIT', '# trap removed')
    path = tmp_path / 'workflow.yml'
    path.write_text(json.dumps(source))
    monkeypatch.setitem(globals(), 'WORKFLOW', path)
    if accepted:
        test_workflow_keeps_merge_checkout_and_shallow_history()
    else:
        with pytest.raises((AssertionError, KeyError, ValueError)):
            test_workflow_keeps_merge_checkout_and_shallow_history()


@pytest.mark.parametrize('variant', ['flow-jobs', 'renamed-label'])
def test_sca_fixture_donor_survives_upstream_label_change(tmp_path, monkeypatch, variant):
    source = _YAML.load_mapping(WORKFLOW.read_text())
    owners = [item for item in source['jobs']['diff']['steps'] if item.get('id') == 'base_scan']
    assert len(owners) == 1
    owners[0]['name'] = 'Upstream presentation change'
    donor = tmp_path / 'donor.yml'
    donor.write_text(json.dumps(source))
    monkeypatch.setitem(globals(), 'WORKFLOW', donor)
    case = tmp_path / 'case'
    case.mkdir()
    test_owned_sca_baseline_fields_preserve_checkout_and_cleanup_contract(case, monkeypatch, variant, True)
    actual = _YAML.load_mapping((case / 'workflow.yml').read_text())
    name = next(item['name'] for item in actual['jobs']['diff']['steps'] if item.get('id') == 'base_scan')
    assert name == ('Original base analysis' if variant == 'renamed-label' else 'Upstream presentation change')
