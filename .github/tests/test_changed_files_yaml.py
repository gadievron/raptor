"""Check changed-file step ownership and YAML layout without running a shell."""

from __future__ import annotations

import json
from pathlib import Path
import sys
from unittest.mock import patch

import pytest

from core.testing.module_registry import fresh_module_tree

_expected = Path(__file__).resolve().with_name("test_changed_files_step.py")
with fresh_module_tree("test_changed_files_step"), patch.object(sys, "path", [str(_expected.parent), *sys.path]):
    import test_changed_files_step as simulation

if simulation.__file__ is None or Path(simulation.__file__).resolve() != _expected:
    raise ImportError("Changed-file simulation belongs to a different checkout")
if (simulation.__spec__ is None or simulation.__spec__.loader is None
        or simulation.__spec__.origin is None
        or Path(simulation.__spec__.origin).resolve() != _expected):
    raise ImportError("Changed-file simulation has a foreign import origin")

pytestmark = simulation.pytestmark
_extract_changed_files_run = simulation._extract_changed_files_run


@pytest.mark.parametrize('layout', [
    'id-first', 'name-first', 'quoted-id', 'single-line-run',
    'flow-step', 'literal-strip', 'folded-run', 'extra-indentation',
])
def test_changed_file_extraction_follows_yaml_fields(tmp_path, layout):
    command = 'python3 .github/scripts/ci_changed_files.py'
    expected = command
    if layout == 'id-first':
        body = '      - id: changed_files\n        run: |\n          ' + command + '\n'
    elif layout == 'name-first':
        body = '      - name: Scope changes\n        id: changed_files\n        run: |\n          ' + command + '\n'
    elif layout == 'quoted-id':
        body = '      - "id": "changed_files"\n        "run": |\n          ' + command + '\n'
    elif layout == 'single-line-run':
        body = '      - id: changed_files\n        run: ' + command + '\n'
    elif layout == 'flow-step':
        body = '      - {id: changed_files, run: ' + json.dumps(command) + '}\n'
    elif layout == 'literal-strip':
        body = '      - id: changed_files\n        run: |-\n          ' + command + '\n'
    elif layout == 'folded-run':
        body = '      - id: changed_files\n        run: >-\n          ' + command + '\n          --owned-source-only\n'
        expected += ' --owned-source-only'
    else:
        body = '        - id: changed_files\n          run: |\n            ' + command + '\n'
    path = tmp_path / 'workflow.yml'
    path.write_text('jobs:\n  owned:\n    steps:\n' + body)
    assert _extract_changed_files_run(path).strip() == expected


@pytest.mark.parametrize('fault', ['duplicate-owner', 'missing-owner', 'missing-run', 'wrong-command'])
def test_changed_file_extraction_refuses_ambiguous_or_missing_owner(tmp_path, fault):
    command = 'python3 .github/scripts/ci_changed_files.py'
    body = '      - id: changed_files\n        run: ' + command + '\n'
    if fault == 'duplicate-owner':
        body *= 2
    elif fault == 'missing-owner':
        body = body.replace('id: changed_files', 'id: other')
    elif fault == 'missing-run':
        body = '      - id: changed_files\n      - id: other\n        run: ' + command + '\n'
    else:
        body = body.replace(command, 'echo unrelated')
    path = tmp_path / 'workflow.yml'
    path.write_text('jobs:\n  owned:\n    steps:\n' + body)
    with pytest.raises(AssertionError):
        _extract_changed_files_run(path)
