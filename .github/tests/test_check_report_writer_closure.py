"""The report-writer closure gate must (a) pass on the current tree,
(b) FAIL when a new unregistered writer prints foreign-derived text,
(c) tolerate stale baseline entries with a warning, and (d) refuse
note-less baseline entries. Hermetic: the fail-direction cases run in
a scratch git repo carrying only the audit module."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / ".github" / "scripts" / "check_report_writer_closure.py"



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

workflow_source = _SOURCE


def _run(args: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        capture_output=True, text=True, cwd=str(cwd or REPO_ROOT),
        check=False,
    )


def _scratch_repo(tmp_path: Path) -> Path:
    """Minimal git repo carrying the real audit module so the gate's
    import resolves against the scratch root."""
    root = tmp_path / "repo"
    (root / "core" / "security").mkdir(parents=True)
    (root / "core" / "__init__.py").write_text("")
    (root / "core" / "security" / "__init__.py").write_text("")
    shutil.copy(
        REPO_ROOT / "core" / "security" / "report_writer_audit.py",
        root / "core" / "security" / "report_writer_audit.py",
    )
    env_git = ["git", "-C", str(root)]
    subprocess.run([*env_git[:2], str(root), "init", "-q"], check=True)
    return root


def _git_add_all(root: Path) -> None:
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)


def _baseline(tmp_path: Path, entries: dict) -> Path:
    p = tmp_path / "baseline.json"
    p.write_text(json.dumps({"entries": entries}))
    return p


# Whole-tree run: genuinely heavy (the gate walks and AST-audits every
# tracked runtime file; it breached the default tier's per-test budget
# on contended CI runners) AND duplicated daily by CI: the lint
# workflow's "Run report-writer closure gate against baseline" step
# (.github/workflows/lint.yml) runs this exact script against the
# current tree on every PR. Trade-off, both directions: unmarking it
# puts a multi-second, contention-sensitive tree scan back in every
# default-tier run for no added coverage; dropping it entirely would
# lose the "0 new" stdout-contract pin and leave the green direction
# untested wherever the lint gate step is not wired (nightly keeps it
# honest). The fail-direction mechanics stay default-tier in the
# scratch-repo tests below.
@pytest.mark.slow
def test_gate_green_on_current_tree():
    cp = _run([])
    assert cp.returncode == 0, cp.stdout + cp.stderr
    assert "0 new" in cp.stdout


def test_new_unregistered_writer_fails(tmp_path):
    root = _scratch_repo(tmp_path)
    (root / "evil_writer.py").write_text(
        "def show(finding):\n"
        "    print(finding.get('title'))\n"
    )
    _git_add_all(root)
    cp = _run(["--root", str(root),
               "--baseline", str(_baseline(tmp_path, {}))])
    assert cp.returncode == 1, cp.stdout + cp.stderr
    assert "NEW unregistered report-writer finding" in cp.stdout
    assert "evil_writer.py" in cp.stdout
    assert "register the file" in cp.stdout


def test_tool_output_writer_fails(tmp_path):
    # The vocabulary covers tool output, not only LLM fields — a raw
    # subprocess-stderr echo is a class member.
    root = _scratch_repo(tmp_path)
    (root / "stderr_echo.py").write_text(
        "def run(proc):\n"
        "    print(proc.stderr)\n"
    )
    _git_add_all(root)
    cp = _run(["--root", str(root),
               "--baseline", str(_baseline(tmp_path, {}))])
    assert cp.returncode == 1
    assert "detail='stderr'" in cp.stdout


def test_sanitised_writer_passes(tmp_path):
    root = _scratch_repo(tmp_path)
    (root / "good_writer.py").write_text(
        "def show(finding, proc):\n"
        "    print(sanitise_for_terminal(finding.get('title')))\n"
        "    print(sanitise_for_terminal(proc.stderr, max_len=500))\n"
    )
    _git_add_all(root)
    cp = _run(["--root", str(root),
               "--baseline", str(_baseline(tmp_path, {}))])
    assert cp.returncode == 0, cp.stdout + cp.stderr


def test_baselined_hit_passes_and_stale_warns(tmp_path):
    root = _scratch_repo(tmp_path)
    (root / "legacy_writer.py").write_text(
        "def show(finding):\n"
        "    print(finding.get('title'))\n"
    )
    _git_add_all(root)
    baseline = _baseline(tmp_path, {
        "legacy_writer.py::show::unsanitised_llm_value::title":
            {"note": "triaged residual for the test"},
        "gone_writer.py::show::unsanitised_llm_value::title":
            {"note": "already fixed"},
    })
    cp = _run(["--root", str(root), "--baseline", str(baseline)])
    assert cp.returncode == 0, cp.stdout + cp.stderr
    assert "stale" in cp.stdout
    assert "gone_writer.py" in cp.stdout


def test_noteless_baseline_entry_refused(tmp_path):
    root = _scratch_repo(tmp_path)
    _git_add_all(root)
    baseline = _baseline(tmp_path, {
        "x.py::f::unsanitised_llm_value::title": {"note": "TODO: later"},
    })
    cp = _run(["--root", str(root), "--baseline", str(baseline)])
    assert cp.returncode != 0
    assert "note" in (cp.stdout + cp.stderr)


def test_mermaid_embed_in_key_free_file_caught(tmp_path):
    # A fence with an unsanitised f-string embed is a finding even
    # when the file contains no _FOREIGN_KEYS member anywhere.
    root = _scratch_repo(tmp_path)
    (root / "diagram_writer.py").write_text(
        "def render(name):\n"
        '    return f"```mermaid\\ngraph LR; {name}\\n```"\n'
    )
    _git_add_all(root)
    cp = _run(["--root", str(root),
               "--baseline", str(_baseline(tmp_path, {}))])
    assert cp.returncode == 1, cp.stdout + cp.stderr
    assert "unsanitised_mermaid_embed" in cp.stdout
    assert "in render()" in cp.stdout


def test_folded_constants_are_findings(tmp_path):
    # Contract against any future content prescreen: the parser folds
    # adjacent string literals and escape sequences into plain
    # ast.Constant values, so these files carry detectable key/fence
    # literals whose SOURCE TEXT never contains the token. A text-level
    # "skip files that don't mention a key" optimisation silently
    # dropped all three of these; the scan must flag every one.
    root = _scratch_repo(tmp_path)
    (root / "p_adjacent.py").write_text(
        "def show(f):\n"
        '    print(f["tit" "le"])\n'
    )
    (root / "p_escaped.py").write_text(
        "def show(f):\n"
        '    print(f["\\x74itle"])\n'
    )
    (root / "p_fence.py").write_text(
        "def render(n):\n"
        '    return f"``\\x60mermaid\\ngraph LR; {n}\\n```"\n'
    )
    _git_add_all(root)
    cp = _run(["--root", str(root),
               "--baseline", str(_baseline(tmp_path, {}))])
    assert cp.returncode == 1, cp.stdout + cp.stderr
    assert "3 NEW" in cp.stdout
    assert "p_adjacent.py" in cp.stdout
    assert "p_escaped.py" in cp.stdout
    assert "p_fence.py" in cp.stdout


def _load_gate_module():
    import importlib.util

    spec = importlib.util.spec_from_file_location("gate_under_test", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    with patch.object(sys, "path", sys.path.copy()):
        spec.loader.exec_module(mod)
    return mod


def test_pool_failure_falls_back_serially(tmp_path, monkeypatch, capsys):
    # Worker initialization adds the scratch repository to the import path.
    monkeypatch.setattr(sys, "path", sys.path.copy())
    # A broken process pool (sandboxes without working semaphores)
    # must degrade to the serial scan with complete findings, not fail
    # or silently return nothing. The pool is forced to fail so this
    # deterministically pins the FALLBACK leg against a direct
    # per-file ground truth. The genuinely pooled leg is covered end
    # to end by the subprocess tests above: they run the script as
    # __main__ (whose worker function pickles under any start method)
    # and assert exact findings, so pooled-vs-serial divergence would
    # fail those.
    root = _scratch_repo(tmp_path)
    (root / "evil_writer.py").write_text(
        "def show(finding):\n"
        "    print(finding.get('title'))\n"
    )
    (root / "clean.py").write_text("X = 1\n")
    _git_add_all(root)

    gate = _load_gate_module()
    rels = gate._candidates(root)
    gate._init_worker(str(root))
    ground_truth = [gate._audit_one(rel) for rel in rels]
    assert any(v.detail == "title" for vs in ground_truth for v in vs)

    def _boom(*args, **kwargs):
        raise OSError("no pool for you")

    monkeypatch.setattr(gate, "ProcessPoolExecutor", _boom)
    fallback = gate._audit_candidates(root, rels)
    assert fallback == ground_truth
    assert "scanning serially" in capsys.readouterr().err


def test_real_baseline_notes_are_filled():
    data = json.loads(
        (REPO_ROOT / ".github" / "scripts" /
         "report_writer_closure_baseline.json").read_text())
    for key, entry in data["entries"].items():
        note = str(entry.get("note", ""))
        assert note.strip() and "TODO" not in note, (
            f"baseline entry {key} lacks a real triage note"
        )


@pytest.mark.parametrize("rel", [
    "core/security/report_writer_audit.py",
    ".github/scripts/report_writer_closure_baseline.json",
])
def test_gate_inputs_exist(rel):
    assert (REPO_ROOT / rel).is_file()


# ---------------------------------------------------------------------------
# Bash manual-audit tier (walk-scope: the AST detector cannot walk
# non-Python launchers).
# ---------------------------------------------------------------------------


def test_new_bash_script_fails_without_manual_audit_entry(tmp_path):
    root = _scratch_repo(tmp_path)
    (root / "libexec").mkdir()
    script = root / "libexec" / "raptor-new-launcher"
    script.write_text("#!/usr/bin/env bash\necho \"$UNTRUSTED\"\n")
    script.chmod(0o755)
    _git_add_all(root)
    cp = _run(["--root", str(root),
               "--baseline", str(_baseline(tmp_path, {}))])
    assert cp.returncode == 1, cp.stdout + cp.stderr
    assert "manual-audit" in cp.stdout
    assert "raptor-new-launcher" in cp.stdout


def test_bash_script_with_manual_audit_entry_passes(tmp_path):
    root = _scratch_repo(tmp_path)
    (root / "libexec").mkdir()
    script = root / "libexec" / "raptor-new-launcher"
    script.write_text("#!/usr/bin/env bash\necho ok\n")
    script.chmod(0o755)
    _git_add_all(root)
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps({
        "entries": {},
        "bash_manual_audit": {
            "libexec/raptor-new-launcher": {
                "note": "reviewed: echoes constants only",
            },
        },
    }))
    cp = _run(["--root", str(root), "--baseline", str(baseline)])
    assert cp.returncode == 0, cp.stdout + cp.stderr
    assert "1 bash manual-audit" in cp.stdout


def test_noteless_bash_entry_refused(tmp_path):
    root = _scratch_repo(tmp_path)
    _git_add_all(root)
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps({
        "entries": {},
        "bash_manual_audit": {"libexec/x": {"note": "TODO: triage"}},
    }))
    cp = _run(["--root", str(root), "--baseline", str(baseline)])
    assert cp.returncode != 0
    assert "missing a real note" in (cp.stdout + cp.stderr)


def test_stale_bash_entry_warns_clean(tmp_path):
    root = _scratch_repo(tmp_path)
    _git_add_all(root)
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps({
        "entries": {},
        "bash_manual_audit": {
            "libexec/raptor-gone": {"note": "reviewed once, now removed"},
        },
    }))
    cp = _run(["--root", str(root), "--baseline", str(baseline)])
    assert cp.returncode == 0, cp.stdout + cp.stderr
    assert "stale bash_manual_audit" in cp.stdout


def test_every_bash_launcher_has_manual_audit_entry():
    """Closure over the REAL tree: the lint workflow's closure gate
    step (and the nightly test_gate_green_on_current_tree run) already
    enforces this; this pin keeps the requirement visible when editing
    the baseline."""
    baseline = json.loads(
        (REPO_ROOT / ".github" / "scripts"
         / "report_writer_closure_baseline.json").read_text())
    assert baseline.get("bash_manual_audit"), (
        "bash_manual_audit section missing")


def test_candidates_preserve_git_filename_bytes(tmp_path, monkeypatch):
    """Quoted or multiline paths must reach the real report detector."""
    import os

    from core.testing.gitrepo import git_run, init_scratch_repo, supports_non_utf8_filenames

    repo = init_scratch_repo(tmp_path)
    names = ["space name", "café", "tab\tname", "line\nname", 'quote"name']
    if os.name == "posix" and supports_non_utf8_filenames(repo):
        names.append(os.fsdecode(b"raw-\xff"))
    expected = {f"core/sample/{name}.py" for name in names}
    excluded = {"core/tests/café.py", "core/fixtures/line\nname.py",
                ".github/café.py", "core/sample/test_café.py"}
    for rel in expected | excluded:
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("def show(finding):\n    print(finding.get('title'))\n")
    git_run(repo, "add", "-A")
    gate = _load_gate_module()
    monkeypatch.setattr(sys, "path", sys.path.copy())
    for quote_path in ("true", "false"):
        git_run(repo, "config", "core.quotePath", quote_path)
        candidates = gate._candidates(repo)
        assert set(candidates) == expected
        assert len(candidates) == len(expected)
        gate._init_worker(str(repo))
        for rel in candidates:
            assert any(v.detail == "title" for v in gate._audit_one(rel)), repr(rel)



def test_report_candidates_decode_raw_git_names_without_creating_them(tmp_path, monkeypatch):
    import subprocess

    from core.testing.module_bindings import patch_module_attribute

    gate = _load_gate_module()
    raw = b"core/sample/raw-\xff.py\0core/sample/line\nname.py\0"
    patch_module_attribute(monkeypatch, gate, "subprocess", "run",
                           lambda *a, **kw: subprocess.CompletedProcess(["git"], 0, stdout=raw, stderr=b""))
    assert gate._candidates(tmp_path) == [
        item.decode("utf-8", "surrogateescape") for item in raw.split(b"\0") if item
    ]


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

