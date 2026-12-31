"""Check how the SCA process tests locate the comment script."""
from __future__ import annotations

from pathlib import Path
import sys
from unittest.mock import patch

import pytest

from core.testing.module_registry import fresh_module_tree

_expected = Path(__file__).resolve().with_name(
    "test_check_report_writer_closure.py"
)
with (
    fresh_module_tree("test_check_report_writer_closure"),
    patch.object(sys, "path", [str(_expected.parent), *sys.path]),
):
    import test_check_report_writer_closure as _process_cases

_spec = _process_cases.__spec__
if (_process_cases.__file__ is None
        or Path(_process_cases.__file__).resolve() != _expected
        or _spec is None or _spec.loader is None or _spec.origin is None
        or Path(_spec.origin).resolve() != _expected):
    raise ImportError("SCA process tests belong to a different tree")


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
    assert _process_cases._comment_script(workflow).strip() == script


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
        _process_cases._comment_script(workflow)
