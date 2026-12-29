"""Simulation tests for the ``changed_files`` workflow step in
tests.yml / codeql.yml.

The step's push branch (tests.yml / codeql.yml) reads the GitHub
compare API, which caps the ``files`` array at 300 entries and
silently returns the FIRST 300 for a bigger diff (the key stays
present — it is not omitted). A truncated list is indistinguishable
from a real one downstream, so the step itself must detect the cap
and discard the list (→ full dispatch).
Preflight now scopes from local Git history instead; its workflow and
failure semantics are covered by scripts/tests/test_preflight_scope.py.
These tests extract each step's ``run:`` script from the workflow
YAML and execute its shared producer command under bash against a
stubbed ``gh``. Producer guards are also checked directly in
scripts/tests/test_ci_changed_files.py; no API requests are made.
"""

from __future__ import annotations

import json
import os
import shutil
import shlex
import stat
import subprocess
import sys
import textwrap
from pathlib import Path
from unittest.mock import patch

import pytest

from core.testing.module_registry import fresh_module_tree, module_registry_scope

REPO_ROOT = Path(__file__).resolve().parents[2]

SCRIPTS = REPO_ROOT / ".github/scripts"
with fresh_module_tree("ci_workflow_yaml"), patch.object(sys, "path", [str(SCRIPTS), *sys.path]):
    import ci_workflow_yaml as workflow_source

EXPECTED_READER = (SCRIPTS / "ci_workflow_yaml.py").resolve()
if workflow_source.__file__ is None or Path(workflow_source.__file__).resolve() != EXPECTED_READER:
    raise ImportError("Workflow reader belongs to a different checkout")
if (workflow_source.__spec__ is None or workflow_source.__spec__.loader is None
        or workflow_source.__spec__.origin is None
        or Path(workflow_source.__spec__.origin).resolve() != EXPECTED_READER):
    raise ImportError("Workflow reader has a foreign import origin")

WORKFLOWS = {
    "tests.yml": REPO_ROOT / ".github/workflows/tests.yml",
    "codeql.yml": REPO_ROOT / ".github/workflows/codeql.yml",
}

pytestmark = pytest.mark.skipif(
    shutil.which("bash") is None,
    reason="needs bash",
)


def _load_filters():
    path = (Path(__file__).resolve().parents[1] / "scripts/compute_filters.py").resolve()
    original_sys_path = sys.path
    try:
        sys.path = [str(path.parent), *original_sys_path]
        import compute_filters as module
    finally:
        sys.path = original_sys_path
    if module.__file__ is None or Path(module.__file__).resolve() != path:
        raise ImportError("compute_filters resolved outside the repository")
    if (module.__spec__ is None or module.__spec__.origin is None
            or Path(module.__spec__.origin).resolve() != path):
        raise ImportError("compute_filters has a foreign import origin")
    return module


with module_registry_scope("compute_filters"):
    filters = _load_filters()


def _extract_changed_files_run(
    workflow: Path, must_contain: str = ".github/scripts/ci_changed_files.py",
) -> str:
    """Read the unique changed-file producer's actual YAML-decoded script."""
    try:
        scopes = workflow_source.step_scopes(workflow.read_text(encoding='utf-8'))
    except workflow_source.SourceError as exc:
        raise AssertionError('unsupported workflow source') from exc
    owners = [step for steps in scopes for step in steps
              if step.get('id') == 'changed_files']
    assert len(owners) == 1, f'expected one changed_files step in {workflow.name}'
    literal_run = owners[0].get('run')
    assert isinstance(literal_run, str), f'changed_files step in {workflow.name} has no literal script'
    assert must_contain in literal_run, f'extracted script lost its {must_contain!r} branch'
    return literal_run


def _run_step(
    tmp_path: Path, workflow: Path, compare_response: dict,
) -> tuple[Path, str]:
    """Execute the extracted step script for a push event against a
    stubbed ``gh`` emitting *compare_response*.

    Returns (changed-files list path, GITHUB_OUTPUT content). The
    script receives an owned RUNNER_TEMP so parallel runs cannot collide;
    its shipped command is executed without rewriting the body.
    """
    script = _extract_changed_files_run(workflow)
    (tmp_path / "scratch").mkdir()

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    response_file = tmp_path / "response.json"
    response_file.write_text(json.dumps(compare_response), encoding="utf-8")
    gh_stub = bin_dir / "gh"
    gh_stub.write_text(
        "#!/usr/bin/env bash\n"
        'cat "$GH_STUB_RESPONSE"\n',
        encoding="utf-8",
    )
    gh_stub.chmod(gh_stub.stat().st_mode | stat.S_IXUSR)

    gh_output = tmp_path / "github_output"
    gh_output.write_text("", encoding="utf-8")
    env = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "GH_STUB_RESPONSE": str(response_file),
        "EVENT": "push",
        "REPO": "owner/repo",
        "PR_NUMBER": "",
        "BEFORE": "a" * 40,
        "AFTER": "b" * 40,
        "GITHUB_OUTPUT": str(gh_output),
        "RUNNER_TEMP": str(tmp_path / "scratch"),
        "VERIFIED_COMPARE": "",
    }
    # Match the runner-injected errexit; -u/pipefail remain owned by the
    # actual shipped script, independent of comments or option spelling.
    proc = subprocess.run(
        ["bash", "-e", "-c", script],
        cwd=REPO_ROOT, env=env, capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 0, (
        f"step script failed:\n{proc.stdout}\n{proc.stderr}"
    )
    out_list = tmp_path / "scratch" / "changed_files.txt"
    return out_list, gh_output.read_text(encoding="utf-8")


@pytest.mark.parametrize("event", ["push", "pull_request"])
def test_rename_into_ignored_tree_keeps_source_scan(tmp_path, event):
    root = Path(__file__).resolve().parents[2]
    rename_workflow = root / ".github/workflows/codeql.yml"
    row = {"filename": "core/tests/fixture.py", "previous_filename": "core/runtime.py"}
    if event == "push":
        listed, output = _run_step(tmp_path, rename_workflow, {"files": [row]})
        assert "list=" in output
    else:
        script = _extract_changed_files_run(rename_workflow)
        listed = tmp_path / "changed_files.txt"
        bindir = tmp_path / "bin"
        bindir.mkdir()
        stub = bindir / "gh"
        stub.write_text(f"#!{sys.executable}\n"
                        "import os, sys\nfrom pathlib import Path\n"
                        "assert sys.argv[1:3] == ['api', '--paginate']\n"
                        "assert sys.argv[4:] == ['--jq', '[(. // [])[]? | {filename, previous_filename}]']\n"
                        "print(Path(os.environ['GH_STUB_RESPONSE']).read_text())\n")
        stub.chmod(0o700)
        response = tmp_path / "pr.json"
        response.write_text(json.dumps([row]))
        result = subprocess.run(
            [shutil.which("bash"), "-c", script], cwd=root, capture_output=True, text=True, timeout=10,
            env={"PATH": str(bindir) + os.pathsep + os.defpath, "HOME": str(tmp_path),
                 "RUNNER_TEMP": str(tmp_path), "EVENT": event, "REPO": "owner/repo", "PR_NUMBER": "4",
                 "GH_STUB_RESPONSE": str(response), "GITHUB_OUTPUT": str(tmp_path / "output")},
        )
        assert result.returncode == 0, result.stdout + result.stderr
    paths = listed.read_text().splitlines()
    assert paths == [row["filename"], row["previous_filename"]]
    assert filters.evaluate(paths)["codeql_python"]


def _compare_response(n_files: int, renames: bool = False) -> dict:
    files = []
    for i in range(n_files):
        entry: dict = {"filename": f"core/pkg/file_{i:04d}.py"}
        if renames:
            entry["previous_filename"] = f"core/pkg/old_{i:04d}.py"
        files.append(entry)
    return {"total_commits": 5, "files": files}


@pytest.mark.parametrize("workflow_name", sorted(WORKFLOWS))
class TestCompareCapTruncation:
    def test_below_cap_keeps_scoped_list(self, tmp_path, workflow_name):
        out_list, gh_output = _run_step(
            tmp_path, WORKFLOWS[workflow_name], _compare_response(299),
        )
        assert out_list.is_file()
        lines = out_list.read_text(encoding="utf-8").splitlines()
        assert len(lines) == 299
        assert "list=" in gh_output

    def test_at_cap_discards_list_for_full_dispatch(
        self, tmp_path, workflow_name,
    ):
        # 300 entries IS what a >300-file diff looks like — the API
        # returns the first 300 with no truncation marker. The step
        # must discard the list (no ``list=`` output), which the
        # scope scripts treat as "no changed-file list" → full
        # dispatch. An exactly-300-file push pays a full run too:
        # fail toward full, never toward silently untested files.
        out_list, gh_output = _run_step(
            tmp_path, WORKFLOWS[workflow_name], _compare_response(300),
        )
        assert not out_list.exists(), (
            "300-entry (cap-sized) list was kept — big landings would "
            "under-dispatch"
        )
        assert "list=" not in gh_output

    def test_error_object_response_stays_fail_open(
        self, tmp_path, workflow_name,
    ):
        # An error-object response (no .files array) yields an EMPTY
        # list that IS handed downstream (``list=`` emitted) — both
        # consumers treat an empty changed-file list as full dispatch
        # (test_scope.main "empty changed-file list";
        # compute_filters._read_changed_files → None → all true).
        out_list, gh_output = _run_step(
            tmp_path, WORKFLOWS[workflow_name],
            {"message": "Server Error"},
        )
        assert out_list.is_file()
        assert out_list.read_text(encoding="utf-8").strip() == ""
        assert "list=" in gh_output



@pytest.mark.parametrize("workflow_name", sorted(WORKFLOWS))
class TestRenameCompanionsDontCountTowardCap:
    def test_renames_kept_and_not_miscounted(self, tmp_path, workflow_name):
        # Both workflows emit previous_filename lines (rename
        # companions). 200 renamed files produce 400 list lines but
        # only 200 API file entries — nowhere near the cap, so the
        # list must be kept, and both path spellings must be in it.
        out_list, gh_output = _run_step(
            tmp_path, WORKFLOWS[workflow_name],
            _compare_response(200, renames=True),
        )
        assert out_list.is_file()
        lines = out_list.read_text(encoding="utf-8").splitlines()
        assert len(lines) == 400
        assert "core/pkg/old_0000.py" in lines
        assert "list=" in gh_output


@pytest.mark.parametrize("workflow_name", sorted(WORKFLOWS))
@pytest.mark.parametrize("size", [2999, 3000], ids=["below-PR-cap", "at-PR-cap"])
def test_pull_request_cap_never_publishes_a_truncated_list(tmp_path, workflow_name, size):
    script = _extract_changed_files_run(WORKFLOWS[workflow_name])
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    tools = tmp_path / "tools"
    tools.mkdir()
    response = tmp_path / "response.json"
    response.write_text(json.dumps(_compare_response(size)["files"]))
    gh = tools / "gh"
    gh.write_text("#!" + sys.executable + "\n" + textwrap.dedent(r'''
        import json, os, sys
        from pathlib import Path
        raw = Path(os.environ["OWNED_PR_RESPONSE"]).read_text()
        query = sys.argv[sys.argv.index("--jq") + 1]
        if ".filename, (.previous_filename // empty)" in query:
            for row in json.loads(raw):
                print(row["filename"])
                if row.get("previous_filename") is not None:
                    print(row["previous_filename"])
        else:
            assert query == "[(. // [])[]? | {filename, previous_filename}]"
            print(raw)
    '''))
    gh.chmod(0o700)
    output = tmp_path / "outputs"
    output.write_text("")
    env = dict(os.environ, PATH=str(tools) + os.pathsep + os.defpath,
               OWNED_PR_RESPONSE=str(response), EVENT="pull_request", REPO="owner/repo",
               PR_NUMBER="42", BEFORE="", AFTER="", VERIFIED_COMPARE="",
               GITHUB_OUTPUT=str(output), RUNNER_TEMP=str(scratch))
    result = subprocess.run(["bash", "-e", "-c", script], cwd=REPO_ROOT, env=env,
                            capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stdout + result.stderr
    target = scratch / "changed_files.txt"
    if size == 3000:
        assert not target.exists(), "PR file cap must retain full scope, not a truncated list"
        assert "list=" not in output.read_text()
    else:
        assert len(target.read_text().splitlines()) == size
        assert "list=" in output.read_text()


@pytest.mark.parametrize('workflow_name', sorted(WORKFLOWS))
@pytest.mark.parametrize('layout', ['leading-comment', 'equivalent-options'])
def test_changed_file_simulation_accepts_equivalent_strict_shell_layout(tmp_path, workflow_name, layout):
    original = _extract_changed_files_run(WORKFLOWS[workflow_name])
    if layout == 'leading-comment':
        script = '# Explain the changed-file boundary.\n' + original
    else:
        script = original.replace('set -euo pipefail', 'set -e -u -o pipefail', 1)
    fixture = tmp_path / 'owned-workflow.yml'
    fixture.write_text('jobs:\n  owned:\n    steps:\n      - id: changed_files\n        run: |\n' + textwrap.indent(script, '          ') + '\n')
    target, outputs = _run_step(tmp_path, fixture, _compare_response(3))
    assert target.read_text().splitlines() == [f'core/pkg/file_{index:04d}.py' for index in range(3)]
    assert 'list=' in outputs


def test_changed_file_simulation_stops_before_later_success_after_failure(tmp_path):
    sentinel = tmp_path / 'must-not-be-created'
    fixture = tmp_path / 'owned-workflow.yml'
    # Only shell builtins: this checks failure ordering, never a real producer
    # or API. The producer name is a source-selection marker in this fixture.
    script = '# .github/scripts/ci_changed_files.py\nfalse\nprintf continued > ' + shlex.quote(str(sentinel)) + '\n'
    fixture.write_text('jobs:\n  owned:\n    steps:\n      - id: changed_files\n        run: |\n' + textwrap.indent(script, '          '))
    with pytest.raises(AssertionError, match='step script failed'):
        _run_step(tmp_path, fixture, {})
    assert not sentinel.exists()


@pytest.mark.parametrize("workflow", ["tests.yml", "codeql.yml"])
@pytest.mark.parametrize("scenario", ["cancelled-predecessor", "pre-policy", "compare-cap"])
def test_real_resolver_and_shell_keep_unverified_paths(tmp_path, workflow, scenario):
    BASE, BEFORE, HEAD = "a" * 40, "b" * 40, "c" * 40
    run = dict(id=12, run_attempt=1, head_sha=BASE, status="completed", conclusion="success",
               event="push", head_branch="main", path=f".github/workflows/{workflow}",
               repository={"full_name": "owner/repo"}, head_repository={"full_name": "owner/repo"})
    job = dict(name="changes", run_id=12, run_attempt=1, head_sha=BASE,
               status="completed", conclusion="success", steps=[] if scenario == "pre-policy" else [{
                   "name": "Record verified push scope v1", "status": "completed", "conclusion": "success",
               }])
    comparison_files = [{"filename": "core/inventory/dead_scope.py"}, {"filename": ".github/tests/latest.py"}]
    if scenario == "compare-cap":
        comparison_files = [{"filename": f"core/changed_{i}.py"} for i in range(300)]
    compare = dict(status="ahead", base_commit={"sha": BASE}, merge_base_commit={"sha": BASE}, files=comparison_files)
    payload = tmp_path / "api.json"
    payload.write_text(json.dumps(dict(run=run, job=job, compare=compare)))
    bindir = tmp_path / "bin"
    bindir.mkdir()
    stub = bindir / "gh"
    stub.write_text(f"#!{sys.executable}\n" + textwrap.dedent('''
        import json,os,sys
        from pathlib import Path
        endpoint=sys.argv[-1]
        with Path(os.environ['API_CALLS']).open('a') as out:out.write(endpoint+'\\n')
        data=json.loads(Path(os.environ['API_DATA']).read_text())
        if '/workflows/' in endpoint: result={'workflow_runs':[data['run']]}
        elif '/jobs?' in endpoint: result={'total_count':1,'jobs':[data['job']]}
        elif '/compare/' in endpoint:
            assert endpoint.endswith(data['run']['head_sha']+'...'+os.environ['GITHUB_SHA'])
            result=data['compare']
        else: raise AssertionError(endpoint)
        print(json.dumps(result))
    '''))
    stub.chmod(0o700)
    output, compare_path, calls = (tmp_path / name for name in ["resolver.out", "compare.json", "calls"])
    env = dict(os.environ, PATH=str(bindir) + os.pathsep + os.environ.get("PATH", ""),
               API_DATA=str(payload), API_CALLS=str(calls), GITHUB_OUTPUT=str(output),
               GITHUB_EVENT_NAME="push", GITHUB_REPOSITORY="owner/repo", GITHUB_REF_NAME="main",
               GITHUB_SHA=HEAD, GITHUB_RUN_ID="99", EVENT="push", REPO="owner/repo", AFTER=HEAD,
               BEFORE=BEFORE)
    resolved = subprocess.run([sys.executable, str(REPO_ROOT / ".github/scripts/ci_push_base.py"),
                               "--workflow", workflow, "--compare-out", str(compare_path)],
                              cwd=REPO_ROOT, env=env, capture_output=True, text=True, timeout=30)
    assert resolved.returncode == 0, resolved.stdout + resolved.stderr
    values = dict(line.split("=", 1) for line in output.read_text().splitlines())
    env.update(BEFORE=values["base"], VERIFIED_COMPARE=values["compare"])
    push_script = _extract_changed_files_run(REPO_ROOT / ".github/workflows" / workflow)
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    env["RUNNER_TEMP"] = str(scratch)
    output.write_text("")
    result = subprocess.run(["bash", "-c", push_script], cwd=REPO_ROOT, env=env,
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
    listed = scratch / "changed_files.txt"
    if scenario == "cancelled-predecessor":
        assert values["base"] == BASE
        assert listed.read_text().splitlines() == [row["filename"] for row in comparison_files]
        assert len(calls.read_text().splitlines()) == 3  # cached compare is not fetched again
    else:
        assert not listed.exists() and "list=" not in output.read_text()
        if scenario == "pre-policy":
            assert values["base"] == "0" * 40 and values["compare"] == ""
