"""Nightly routing keeps focused suites and native crash coverage explicit."""

import ast
from pathlib import Path
import re
import shlex
import subprocess
import sys
import textwrap

import pytest

_WORKFLOW = Path(__file__).resolve().parents[2] / ".github/workflows/nightly.yml"

_original_sys_path = sys.path
try:
    sys.path = [str(_WORKFLOW.parents[1] / "scripts"), *_original_sys_path]
    import check_workflow_pipefail as parser

    _expected_parser = (_WORKFLOW.parents[1] / "scripts/check_workflow_pipefail.py").resolve()
    if parser.__file__ is None or Path(parser.__file__).resolve() != _expected_parser:
        raise ImportError("check_workflow_pipefail resolved outside the repository")
    if (parser.__spec__ is None or parser.__spec__.origin is None
            or Path(parser.__spec__.origin).resolve() != _expected_parser):
        raise ImportError("check_workflow_pipefail has a foreign import origin")
finally:
    sys.path = _original_sys_path


def _jobs():
    """Read the repo's block-style workflow using its stdlib step parser."""
    text = _WORKFLOW.read_text()
    jobs = {}
    current = None
    for line in text.split("\njobs:\n", 1)[1].splitlines():
        match = re.fullmatch(r"  ([A-Za-z0-9_-]+):", line)
        if match:
            current = match.group(1)
            jobs[current] = {"steps": []}
        elif current is not None and line.startswith("    needs: "):
            jobs[current]["needs"] = line.removeprefix("    needs: ")
        elif current is not None and line.startswith("    if: "):
            jobs[current]["if"] = line.removeprefix("    if: ")
    for step in parser.parse_steps(str(_WORKFLOW), text):
        jobs[step.job]["steps"].append({
            "run": textwrap.dedent("\n".join(step.run_body)),
        })
    assert jobs and all("if" in job for job in jobs.values())
    return jobs


def _condition(expression, event, suite):
    """Evaluate the workflow's small boolean predicate without eval/exec."""
    text = expression.replace("github.event_name", "event").replace("inputs.suite", "suite")
    tree = ast.parse(text.replace("||", "or").replace("&&", "and"), mode="eval")

    def value(node):
        if isinstance(node, ast.Expression):
            return value(node.body)
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name):
            return {"event": event, "suite": suite}[node.id]
        if isinstance(node, ast.BoolOp):
            values = [value(v) for v in node.values]
            if isinstance(node.op, ast.Or):
                return any(values)
            assert isinstance(node.op, ast.And)
            return all(values)
        assert isinstance(node, ast.Compare) and len(node.ops) == 1
        left, right = value(node.left), value(node.comparators[0])
        if isinstance(node.ops[0], ast.Eq):
            return left == right
        assert isinstance(node.ops[0], ast.NotEq)
        return left != right

    return value(tree)


def _commands(job):
    for step in job["steps"]:
        for line in step.get("run", "").replace("\\\n", " ").splitlines():
            if not line.strip().startswith(("python -m pytest ",
                                             "python .github/scripts/pytest_session_watchdog.py ")):
                continue
            tokens = shlex.split(line, comments=True)
            if tokens[:2] == ["python", ".github/scripts/pytest_session_watchdog.py"]:
                assert "--" in tokens, "watchdog must separate its child command"
                tokens = tokens[tokens.index("--") + 1:]
                assert tokens[:3] == ["python", "-m", "pytest"], "watchdog must run pytest"
            if tokens[:3] == ["python", "-m", "pytest"]:
                yield tokens[3:]


@pytest.mark.parametrize("event,suite,expected", [
    ("schedule", "", {"slow-integration", "java-query-regressions", "cpp-query-regressions", "semgrep-regressions", "intentional-crashes"}),
    ("workflow_dispatch", "full", {"slow-integration", "java-query-regressions", "cpp-query-regressions", "semgrep-regressions", "intentional-crashes"}),
    ("workflow_dispatch", "crashes", {"intentional-crashes"}),
    ("workflow_dispatch", "semgrep", {"semgrep-regressions"}),
    ("workflow_dispatch", "java", {"java-query-regressions"}),
    ("workflow_dispatch", "cpp", {"cpp-query-regressions"}),
])
def test_job_routing(event, suite, expected):
    jobs = _jobs()
    dependent = jobs['slow-skip-budget']
    assert dependent['needs'] == 'slow-integration'
    assert dependent['if'] == "${{ always() && !cancelled() && needs.slow-integration.result != 'skipped' }}"
    assert {name for name, job in jobs.items()
            if name != 'slow-skip-budget' and _condition(job["if"], event, suite)} == expected



def test_engine_cases_are_excluded_from_both_broad_lanes_and_retry():
    jobs = _jobs()
    dedicated = list(_commands(jobs["semgrep-regressions"]))
    assert len(dedicated) == 1
    assert "engine/semgrep/tests" in dedicated[0]
    metadata_case = "packages/semgrep/tests/test_runner.py::TestSandboxMetadataIntegration"
    assert metadata_case in dedicated[0]
    assert dedicated[0][dedicated[0].index("-m") + 1] == "slow or integration"
    broad = list(_commands(jobs["slow-integration"]))
    for command in broad:
        assert "--ignore=engine/semgrep/tests" in command
        assert "--deselect=" + metadata_case in command
        if "--lf" in command:
            assert "--last-failed-no-failures=none" in command
    assert {command[command.index("-m") + 1] for command in broad} == {"slow and not integration", "integration"}
    # Require the actual lanes, rather than a global invocation count.
    integration = [command for command in broad if command[command.index("-m") + 1] == "integration"]
    assert any("--lf" not in command for command in integration), "full integration pass missing"
    assert any("--lf" in command and "--last-failed-no-failures=none" in command
               for command in integration), "failed-only integration retry missing"


@pytest.mark.parametrize("body,success", [
    ('<testsuite><testcase name="executed"/></testsuite>', True),
    ('<testsuite/>', False),
    ('<testsuite><testcase name="missing-tool"><skipped/></testcase></testsuite>', False),
])
def test_dedicated_job_rejects_empty_or_skipped_results(tmp_path, body, success):
    job = _jobs()["semgrep-regressions"]
    script = next(s["run"] for s in job["steps"] if "scan-regressions.xml\" <<'PY'" in s.get("run", ""))
    guard = script.split("<<'PY'\n", 1)[1].rsplit("\nPY", 1)[0]
    report = tmp_path / "results.xml"
    report.write_text(body)
    process = subprocess.run([sys.executable, "-c", guard, str(report)],
                             capture_output=True, text=True, timeout=5)
    assert (process.returncode == 0) is success, process.stderr



def test_crash_job_runs_contained_fixtures_and_normal_sandbox_contracts():
    commands = list(_commands(_jobs()["intentional-crashes"]))
    assert all("--run-crash-tests" not in command for command in commands)
    assert all("--allow-raw-crashes" not in command for command in commands)
    assert any("core/testing/tests/test_expected_crash.py" in command for command in commands)
    sandbox = next(command for command in commands
                   if any("test_segfault_detected" in arg for arg in command))
    assert sandbox[sandbox.index("-m") + 1] == ""
    assert any("test_confirms_panic_as_crash" in arg for arg in sandbox)
    assert any("test_apple_compiler_can_load_sdk_under_read_restrictions" in arg
               for command in commands for arg in command)


@pytest.mark.parametrize("report_name,minimum", [
    pytest.param("intentional-crashes.xml", 13, id="contained"),
    pytest.param("sandbox-signal-contracts.xml", 7, id="sandbox-status"),
])
@pytest.mark.parametrize("scenario", ["complete", "empty", "short", "skipped"])
def test_crash_job_requires_real_native_coverage(tmp_path, report_name, minimum, scenario):
    count = {"complete": minimum, "empty": 0, "short": minimum - 1,
             "skipped": minimum}[scenario]
    body = '<testsuite>' + '<testcase/>' * count + '</testsuite>'
    if scenario == "skipped":
        body = body.replace('<testcase/>', '<testcase><skipped/></testcase>', 1)
    job = _jobs()["intentional-crashes"]
    script = next(s["run"] for s in job["steps"]
                  if report_name + '\" <<' in s.get("run", ""))
    guard = script.split("<<'PY'\n", 1)[1].rsplit("\nPY", 1)[0]
    report = tmp_path / "results.xml"
    report.write_text(body)
    process = subprocess.run([sys.executable, "-c", guard, str(report)],
                             capture_output=True, text=True, timeout=5)
    assert (process.returncode == 0) is (scenario == "complete"), process.stderr


@pytest.mark.parametrize("job,guard", [
    ("slow-integration", "test_engine_cases_are_excluded_from_both_broad_lanes_and_retry"),
    ("intentional-crashes", "test_crash_job_runs_contained_fixtures_and_normal_sandbox_contracts"),
])
def test_routing_guards_accept_additional_safe_commands(monkeypatch, job, guard):
    jobs = _jobs()
    command = next(_commands(jobs[job]))
    jobs[job]["steps"].append({"run": "python -m pytest " + shlex.join(command)})
    monkeypatch.setattr(sys.modules[__name__], "_jobs", lambda: jobs)
    globals()[guard]()


@pytest.mark.parametrize("change", ["retry-flag", "retry-empty-fallback", "full-integration-pass"])
def test_routing_guard_requires_first_pass_and_failed_only_retry(monkeypatch, change):
    jobs = _jobs()
    changed = False
    for step in jobs["slow-integration"]["steps"]:
        body = step["run"]
        if "--last-failed-no-failures=none" not in body:
            continue
        if change == "retry-flag":
            replacement = body.replace("--lf ", "")
        elif change == "retry-empty-fallback":
            replacement = body.replace("--last-failed-no-failures=none", "--last-failed-no-failures=all")
        else:
            replacement = body.replace('--cache-clear -m integration', '--cache-clear --lf -m integration')
        assert replacement != body
        step["run"] = replacement
        changed = True
    assert changed, "the actual integration/retry owner was not exercised"
    monkeypatch.setattr(sys.modules[__name__], "_jobs", lambda: jobs)
    with pytest.raises(AssertionError):
        test_engine_cases_are_excluded_from_both_broad_lanes_and_retry()


@pytest.mark.parametrize("omitted", ["--ignore=engine/semgrep/tests", "--deselect=packages/semgrep/tests/test_runner.py::TestSandboxMetadataIntegration"])
def test_additional_broad_commands_still_require_exclusions(monkeypatch, omitted):
    jobs = _jobs()
    command = next(_commands(jobs["slow-integration"]))
    assert omitted in command
    command = [arg for arg in command if arg != omitted]
    jobs["slow-integration"]["steps"].append({"run": "python -m pytest " + shlex.join(command)})
    monkeypatch.setattr(sys.modules[__name__], "_jobs", lambda: jobs)
    with pytest.raises(AssertionError):
        test_engine_cases_are_excluded_from_both_broad_lanes_and_retry()


def test_extra_retry_cannot_fall_back_to_running_everything(monkeypatch):
    jobs = _jobs()
    command = next(command for command in _commands(jobs["slow-integration"]) if "--lf" in command)
    command = ["--last-failed-no-failures=all" if arg == "--last-failed-no-failures=none" else arg
               for arg in command]
    jobs["slow-integration"]["steps"].append({"run": "python -m pytest " + shlex.join(command)})
    monkeypatch.setattr(sys.modules[__name__], "_jobs", lambda: jobs)
    with pytest.raises(AssertionError):
        test_engine_cases_are_excluded_from_both_broad_lanes_and_retry()
