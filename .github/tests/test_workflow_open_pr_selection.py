"""Check the workflow extractor used by the auto-PR process tests."""
from __future__ import annotations

import json
from pathlib import Path
import sys
from unittest.mock import patch

import pytest

from core.testing.module_registry import fresh_module_tree

_expected = Path(__file__).resolve().with_name("test_check_report_writer_closure.py")
with (
    fresh_module_tree("test_check_report_writer_closure"),
    patch.object(sys, "path", [str(_expected.parent), *sys.path]),
):
    import test_check_report_writer_closure as _process_cases

_spec = _process_cases.__spec__
if (_process_cases.__file__ is None or Path(_process_cases.__file__).resolve() != _expected
        or _spec is None or _spec.loader is None or _spec.origin is None
        or Path(_spec.origin).resolve() != _expected):
    raise ImportError("Auto-PR process tests belong to a different source tree")


@pytest.mark.parametrize("variant,accepted", [
    ("block", True), ("id-first-next", True), ("renamed-caption", True), ("flow", True),
    ("yaml-comment", True), ("env-decoy", True), ("quoted-run-marker", True),
    ("in-run-comment", True), ("preassignment-danger", True), ("unrelated-fields", True),
    ("missing-owner", False), ("duplicate-owners", False), ("duplicate-assignment", False),
    ("non-string-run", False), ("unicode-separator", False),
])
def test_owned_selection_extraction_stays_in_its_literal_run(
        tmp_path, monkeypatch, variant, accepted):
    selection = 'pr_num=$(gh pr list owned-source-only)\necho owned-selection\n'
    run = 'echo owned-before\n' + selection
    if variant == "quoted-run-marker":
        run = '\"pr_num=$(gh pr list SHOULD_NOT_RUN)\"\n' + run
    elif variant == "in-run-comment":
        run = '# pr_num=$(gh pr list SHOULD_NOT_RUN)\n' + run
    elif variant == "preassignment-danger":
        run = 'git push --force-with-lease SHOULD_NOT_RUN\n' + run
    elif variant == "missing-owner":
        run = 'echo no-selection-owner\n'
    elif variant == "duplicate-assignment":
        run += selection
    elif variant == "non-string-run":
        run = {"pr_num=$(gh pr list SHOULD_NOT_RUN)": "inert data"}
    elif variant == "unicode-separator":
        run = 'echo before\u2028' + selection
    owner = {"name": "Selection caption", "env": {}, "run": run}
    following = {"id": "following-owned", "name": "Following caption", "run": "echo FOLLOWING_STEP"}
    steps = [owner, following]
    if variant == "duplicate-owners":
        steps.append(dict(owner))
    elif variant == "env-decoy":
        owner["env"]["TRAP"] = "pr_num=$(gh pr list SHOULD_NOT_RUN)"
    elif variant == "unrelated-fields":
        steps.insert(0, {"uses": "example/owned@source-only",
                         "with": "${{ inputs.owned }}", "env": "${{ inputs.owned }}"})
    document = {"jobs": {"owned": {"steps": steps}}}
    if variant in {"block", "id-first-next", "renamed-caption"}:
        caption = "Renamed harmless caption" if variant == "renamed-caption" else owner["name"]
        text = 'jobs:\n  owned:\n    steps:\n      - name: ' + caption + '\n        run: |\n'
        text += ''.join('          ' + line + '\n' for line in run.split('\n')[:-1])
        if variant == "id-first-next":
            text += '      - id: following-owned\n        name: Following caption\n        run: echo FOLLOWING_STEP\n'
        else:
            text += '      - name: Following caption\n        id: following-owned\n        run: echo FOLLOWING_STEP\n'
    else:
        text = json.dumps(document)
    if variant == "yaml-comment":
        text = '# pr_num=$(gh pr list SHOULD_NOT_RUN)\n' + text
    if variant == "unicode-separator":
        decoded = _process_cases.workflow_source.load_mapping(text)
        assert decoded["jobs"]["owned"]["steps"][0]["run"] == run
        assert "\u2028" in run
    path = tmp_path / ".github/workflows/owned.yml"
    path.parent.mkdir(parents=True)
    path.write_text(text)
    monkeypatch.setattr(_process_cases, "REPO", tmp_path)
    if accepted:
        assert _process_cases._selection_script("owned.yml") == "set -eu\n" + selection
    else:
        with pytest.raises(AssertionError):
            _process_cases._selection_script("owned.yml")
