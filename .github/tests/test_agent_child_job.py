"""The job that runs RAPTOR's commands in an agent child is always required."""

from pathlib import Path

import yaml

_ROOT = Path(__file__).resolve().parents[2]
_JOB = "agent-child-commands"
_TEST = "core/orchestration/tests/test_agent_child_commands.py"


def test_job_has_no_filter_and_gates_the_suite():
    workflow = yaml.safe_load((_ROOT / ".github/workflows/tests.yml").read_text())
    job = workflow["jobs"][_JOB]
    assert not {"if", "needs", "continue-on-error"} & job.keys()
    assert not any({"if", "continue-on-error"} & step.keys() for step in job["steps"])
    assert any(_TEST in step.get("run", "") for step in job["steps"])
    assert _JOB in workflow["jobs"]["tests-passed"]["needs"]


def test_missing_tools_fail_in_that_job():
    assert f'os.environ.get("GITHUB_JOB") == "{_JOB}"' in (_ROOT / _TEST).read_text()
