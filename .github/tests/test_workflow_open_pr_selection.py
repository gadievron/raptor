"""Run actual auto-PR workflow selections against an owned fake gh executable."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
from textwrap import dedent

import pytest

REPO = Path(__file__).resolve().parents[2]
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
    lines = (REPO / ".github/workflows" / workflow).read_text().splitlines()
    start = next(i for i, line in enumerate(lines)
                 if "pr_num=$(gh pr list" in line or "existing=$(gh pr list" in line)
    end = next((i for i in range(start + 1, len(lines))
                if lines[i].startswith("      - name:")), len(lines))
    return "set -eu\n" + dedent("\n".join(lines[start:end])) + "\n"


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
