"""Run actual auto-PR workflow selections against an owned fake gh executable."""
from __future__ import annotations

import json
from pathlib import Path
import sys

import pytest

REPO = Path(__file__).resolve().parents[2]
_original_sys_path = sys.path
try:
    sys.path = [str(REPO / ".github/scripts"), *_original_sys_path]
    import ci_workflow_yaml as _SOURCE

    _expected_reader = (REPO / ".github/scripts/ci_workflow_yaml.py").resolve()
    if (_SOURCE.__file__ is None
            or Path(_SOURCE.__file__).resolve() != _expected_reader):
        raise ImportError("ci_workflow_yaml resolved outside the repository")
    if (_SOURCE.__spec__ is None or _SOURCE.__spec__.origin is None
            or Path(_SOURCE.__spec__.origin).resolve() != _expected_reader):
        raise ImportError("ci_workflow_yaml has a foreign import origin")
finally:
    sys.path = _original_sys_path


def _selection_script(workflow: str) -> str:
    source = _SOURCE.load_mapping((REPO / ".github/workflows" / workflow).read_text())
    jobs = source.get("jobs", {})
    assert isinstance(jobs, dict), "literal workflow jobs required"
    matches = []
    markers = ("pr_num=$(gh pr list", "existing=$(gh pr list")
    for job in jobs.values():
        assert isinstance(job, dict), "literal workflow job required"
        steps = job.get("steps", [])
        assert isinstance(steps, list) and all(isinstance(step, dict) for step in steps)
        for step in steps:
            if "run" not in step:
                continue
            run = step["run"]
            assert isinstance(run, str), "literal run source required"
            rows = run.split("\n")
            starts = [index for index, row in enumerate(rows)
                      if row.lstrip(" \t").startswith(markers)]
            if starts:
                assert len(starts) == 1, "unique selection assignment required in its run"
                matches.append("\n".join(rows[starts[0]:]))
    assert len(matches) == 1, "unique selection run owner required"
    tail = matches[0]
    return "set -eu\n" + tail + ("" if tail.endswith("\n") else "\n")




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
        decoded = _SOURCE.load_mapping(text)
        assert decoded["jobs"]["owned"]["steps"][0]["run"] == run
        assert "\u2028" in run
    path = tmp_path / ".github/workflows/owned.yml"
    path.parent.mkdir(parents=True)
    path.write_text(text)
    monkeypatch.setitem(globals(), "REPO", tmp_path)
    if accepted:
        assert _selection_script("owned.yml") == "set -eu\n" + selection
    else:
        with pytest.raises(AssertionError):
            _selection_script("owned.yml")


# Both workflow process families use the same origin-checked canonical reader.






