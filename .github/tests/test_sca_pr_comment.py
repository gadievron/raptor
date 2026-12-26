"""Exercise the real workflow comment script against a paginated fake API."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

REPO = Path(__file__).resolve().parents[2]

_original_sys_path = sys.path
try:
    sys.path = [str(REPO / ".github/scripts"), *_original_sys_path]
    import ci_workflow_yaml as workflow_source

    _expected_reader = (REPO / ".github/scripts/ci_workflow_yaml.py").resolve()
    if (workflow_source.__file__ is None
            or Path(workflow_source.__file__).resolve() != _expected_reader):
        raise ImportError("ci_workflow_yaml resolved outside the repository")
    if (workflow_source.__spec__ is None or workflow_source.__spec__.origin is None
            or Path(workflow_source.__spec__.origin).resolve() != _expected_reader):
        raise ImportError("ci_workflow_yaml has a foreign import origin")
finally:
    sys.path = _original_sys_path


def _comment_script(workflow):
    try:
        scopes = workflow_source.step_scopes(workflow)
    except workflow_source.SourceError as exc:
        raise AssertionError('unsupported workflow source') from exc
    owners = [step for steps in scopes for step in steps if step.get('id') == 'comment']
    assert len(owners) == 1, 'expected one comment step'
    script = owners[0].get('run')
    assert isinstance(script, str) and script.strip(), 'comment step has no literal script'
    return script


@pytest.mark.parametrize('bot_comment,fail_api', [(True, False), (False, False), (True, True)])
def test_comment_uses_bot_author_and_all_pages(tmp_path, bot_comment, fail_api):
    if not shutil.which('jq'):
        pytest.skip('jq is required by the fake GitHub API')
    workflow = (REPO / '.github/workflows/sca-pr-gate.yml').read_text()
    script = _comment_script(workflow)
    # Keep the test's files isolated while exercising the actual workflow body.
    body_file = tmp_path / 'diff.md'
    body_file.write_text('SCA results')
    script = script.replace('/tmp/sca-diff.md', '"$GH_REPORT"')
    runner_temp = tmp_path / 'runner temporary files'
    runner_temp.mkdir()
    marker = '<!-- raptor-sca-pr-gate -->'
    pages = [[{'id': 1, 'user': {'login': 'contributor'}, 'body': marker}]]
    pages.append([{'id': 42, 'user': {'login': 'github-actions[bot]' if bot_comment else 'reviewer'}, 'body': marker}])
    fixture = tmp_path / 'pages.json'
    fixture.write_text(json.dumps(pages))
    calls = tmp_path / 'calls.jsonl'
    output = tmp_path / 'output'
    fake = tmp_path / 'gh'
    fake.write_text('''#!/usr/bin/env python3
import json, os, subprocess, sys
from pathlib import Path
args = sys.argv[1:]
with open(os.environ['CALLS'], 'a') as f:
    f.write(json.dumps(args) + '\\n')
if '--paginate' in args:
    assert '--slurp' in args
    assert 'per_page=100' in args[args.index('--slurp') + 1]
    if os.environ['FAIL_API'] == '1':
        sys.exit(1)
    result = subprocess.run(['jq', '-r', args[args.index('--jq') + 1]],
        input=Path(os.environ['PAGES']).read_text(), text=True)
    sys.exit(result.returncode)
''')
    fake.chmod(0o755)
    result = subprocess.run(['bash', '-c', script], env=dict(
        os.environ, PATH=f'{tmp_path}{os.pathsep}{os.environ["PATH"]}',
        REPO='owner/repo', PR='12', GITHUB_OUTPUT=str(output),
        RUNNER_TEMP=str(runner_temp), GH_REPORT=str(body_file),
        CALLS=str(calls), PAGES=str(fixture), FAIL_API=str(int(fail_api)),
    ), capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr
    actions = [json.loads(line) for line in calls.read_text().splitlines()]
    if fail_api:
        assert len(actions) == 1
        assert output.read_text() == 'posted=false\n'
    else:
        assert output.read_text() == 'posted=true\n'
        if bot_comment:
            assert actions[1][:3] == ['api', '-X', 'PATCH']
            assert actions[1][3] == '/repos/owner/repo/issues/comments/42'
        else:
            assert actions[1][:3] == ['pr', 'comment', '12']


@pytest.mark.parametrize('layout', ['original', 'renamed', 'quoted', 'inserted-step', 'inline-script'])
def test_comment_script_uses_step_identity_not_neighbor_labels(layout):
    script = 'echo owned-source-only'
    owner = ('      - name: Post PR comment\n        id: comment\n'
             '        run: |\n          ' + script + '\n')
    if layout == 'renamed':
        owner = owner.replace('name: Post PR comment', 'name: Explain SCA delta')
    elif layout == 'quoted':
        owner = owner.replace('id: comment', '"id": "comment"').replace('name: Post PR comment', "name: 'Post PR comment'")
    elif layout == 'inserted-step':
        owner += '      - name: Unrelated source fixture\n        run: echo unrelated\n'
    elif layout == 'inline-script':
        owner = owner.replace('run: |\n          ' + script, 'run: ' + script)
    workflow = 'jobs:\n  owned:\n    steps:\n' + owner + '      - name: Upload debug logs\n        uses: actions/upload-artifact@owned\n'
    assert _comment_script(workflow).strip() == script


@pytest.mark.parametrize('fault', ['duplicate-owner', 'missing-owner', 'missing-script'])
def test_comment_script_refuses_ambiguous_or_missing_owner(fault):
    owner = '      - name: Post PR comment\n        id: comment\n        run: |\n          echo owned-source-only\n'
    if fault == 'duplicate-owner':
        owner *= 2
    elif fault == 'missing-owner':
        owner = owner.replace('id: comment', 'id: unrelated')
    else:
        owner = owner.replace('        run: |\n          echo owned-source-only\n', '')
    workflow = 'jobs:\n  owned:\n    steps:\n' + owner + '      - name: Upload debug logs\n        uses: actions/upload-artifact@owned\n'
    with pytest.raises(AssertionError):
        _comment_script(workflow)
