"""Run actual auto-PR workflow selections against an owned fake gh executable."""
from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
import subprocess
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
WORKFLOWS = {
    "refit-sca-calibration.yml": "auto/sca-calibration-refit",
    "refresh-sca-calibration.yml": "auto/sca-calibration-refresh",
    "refresh-sca-data.yml": "auto/sca-data-refresh",
    "refresh-sca-project-samples.yml": "auto/sca-project-samples-refresh",
    "refresh-public-suffix-list.yml": "auto/public-suffix-list-refresh",
    "sca-stress-sweep.yml": "auto/sca-stress-baseline-refresh",
    "sca-self-bump.yml": "sca-self-bump",
}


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


@pytest.mark.parametrize("workflow", WORKFLOWS)
@pytest.mark.parametrize("scenario", ["closed", "merged", "other-base", "open",
                                     "list-failure", "create-failure", "missing-label"])
def test_auto_pr_selection_uses_only_open_matching_request(tmp_path, workflow, scenario):
    branch = WORKFLOWS[workflow]
    # Old requests remain discoverable by branch even after its remote ref is recreated.
    rows = [{"number": 41, "state": "CLOSED", "head": branch, "base": "main"}]
    if scenario == "merged":
        rows[0]["state"] = "MERGED"
    if scenario == "other-base":
        rows.append({"number": 72, "state": "OPEN", "head": branch, "base": "release"})
    if scenario == "open":
        rows.append({"number": 73, "state": "OPEN", "head": branch, "base": "main"})
    fixture = tmp_path / "pulls.json"
    fixture.write_text(json.dumps(rows))
    calls = tmp_path / "calls.jsonl"
    fake = tmp_path / "gh"
    fake.write_text("#!" + sys.executable + "\n" + r'''
import json, os, sys
from pathlib import Path
args = sys.argv[1:]
with Path(os.environ["CALLS"]).open("a") as output:
    output.write(json.dumps(args) + "\n")
assert args[:1] == ["pr"]
assert args[args.index("--repo") + 1] == "owner/repo"
scenario = os.environ["SCENARIO"]
if args[1] == "list":
    if scenario == "list-failure":
        sys.exit(9)
    assert args[args.index("--head") + 1] == os.environ["BRANCH"]
    assert args[args.index("--base") + 1] == "main"
    assert args[args.index("--state") + 1] == "open"
    rows = json.loads(Path(os.environ["PULLS"]).read_text())
    selected = [r for r in rows if r["state"] == "OPEN"
                and r["head"] == os.environ["BRANCH"] and r["base"] == "main"]
    if selected:
        print(selected[0]["number"])
elif args[1] == "create":
    if scenario == "create-failure":
        sys.exit(11)
    assert args[args.index("--base") + 1] == "main"
    assert args[args.index("--head") + 1] == os.environ["BRANCH"]
    print("https://github.com/owner/repo/pull/107")
elif args[1] == "edit":
    target = args[args.index("--repo") + 2]
    assert target in {"73", "https://github.com/owner/repo/pull/73",
                      "https://github.com/owner/repo/pull/107"}, target
    if "--add-label" in args and scenario == "missing-label":
        sys.exit(1)
elif args[1] == "view":
    assert args[args.index("--repo") + 2] == "73"
    print("https://github.com/owner/repo/pull/73")
else:
    raise AssertionError(args)
''')
    fake.chmod(0o700)
    home = tmp_path / "home"
    home.mkdir(mode=0o700)
    (tmp_path / "pr-body.md").write_text("synthetic review body")
    env = {
        "PATH": str(tmp_path) + ":/usr/bin:/bin", "HOME": str(home),
        "GITHUB_REPOSITORY": "owner/repo", "REPO": "owner/repo",
        "BRANCH": branch, "branch": branch, "BODY": "synthetic review body",
        "RUNNER_TEMP": str(tmp_path), "summary": str(tmp_path / "pr-body.md"),
        "GITHUB_STEP_SUMMARY": str(tmp_path / "summary.md"),
        "CALLS": str(calls), "PULLS": str(fixture), "SCENARIO": scenario,
    }
    result = subprocess.run(["/bin/bash", "-c", _selection_script(workflow)],
                            cwd=tmp_path, env=env, capture_output=True,
                            text=True, timeout=10)
    actions = [json.loads(line) for line in calls.read_text().splitlines()]
    assert actions[0][:2] == ["pr", "list"]
    if scenario == "list-failure":
        assert result.returncode == 9
        assert len(actions) == 1
        return
    if scenario == "create-failure":
        assert result.returncode == 11
        assert [a[1] for a in actions] == ["list", "create"]
        return
    assert result.returncode == 0, result.stderr
    creates = [a for a in actions if a[1] == "create"]
    edits = [a for a in actions if a[1] == "edit"]
    labels = [a for a in edits if "--add-label" in a]
    assert labels, actions
    if scenario == "open":
        assert not creates
        assert any("--body" in a or "--body-file" in a for a in edits)
        assert all(a[a.index("--repo") + 2] in {
            "73", "https://github.com/owner/repo/pull/73"} for a in edits)
    else:
        assert len(creates) == 1
        assert all(a[a.index("--repo") + 2] ==
                   "https://github.com/owner/repo/pull/107" for a in edits)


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
workflow_source = _SOURCE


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

