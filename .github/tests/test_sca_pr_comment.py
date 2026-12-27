"""Exercise the real workflow comment script against a paginated fake API."""
from __future__ import annotations

from pathlib import Path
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
