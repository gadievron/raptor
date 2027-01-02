"""Tiers that launch children beside live credentials need a real sandbox.

The deps container has no usable user/mount namespaces, so the launch guard
refuses there. `_tier.yml` enables namespaces only on its runner path.
"""

from pathlib import Path

import pytest
import yaml

_WORKFLOWS = Path(__file__).resolve().parents[1] / "workflows"


def _load(name):
    return yaml.safe_load((_WORKFLOWS / name).read_text(encoding="utf-8"))


@pytest.mark.parametrize("tier", ["engine", "source_intel", "llm_analysis", "fuzzing", "codeql"])
def test_sandboxed_tier_never_selects_the_container(tier):
    callers = [job["with"] for job in _load("tests.yml")["jobs"].values()
               if job.get("uses") == "./.github/workflows/_tier.yml"
               and job["with"]["tier"] == tier]
    assert len(callers) == 1
    assert callers[0]["use_container"] is False


def test_runner_path_enables_namespaces_before_running_tests():
    steps = _load("_tier.yml")["jobs"]["runner"]["steps"]
    enable = [i for i, step in enumerate(steps)
              if step.get("uses") == "./.github/actions/enable-userns"]
    tests = [i for i, step in enumerate(steps) if step.get("id") == "test_profiles"]
    assert len(enable) == len(tests) == 1 and enable[0] < tests[0]
    assert "if" not in steps[enable[0]]


@pytest.mark.parametrize("name", [
    "slow-integration", "semgrep-regressions", "cpp-query-regressions", "intentional-crashes"])
def test_nightly_jobs_that_start_real_tools_enable_namespaces_first(name):
    steps = _load("nightly.yml")["jobs"][name]["steps"]
    enable = [i for i, step in enumerate(steps)
              if step.get("uses") == "./.github/actions/enable-userns"]
    tests = [i for i, step in enumerate(steps) if "pytest " in step.get("run", "")]
    assert len(enable) == 1 and tests and enable[0] < tests[0]


@pytest.mark.parametrize("workflow,name", [
    ("tests.yml", "sandbox-feature-matrix"), ("sandbox-matrix.yml", "feature-matrix")])
def test_matrix_lanes_with_namespaces_get_them_from_the_host(workflow, name):
    steps = _load(workflow)["jobs"][name]["steps"]
    enable = [i for i, step in enumerate(steps)
              if step.get("uses") == "./.github/actions/enable-userns"]
    lanes = [i for i, step in enumerate(steps)
             if "run-matrix.sh" in step.get("run", "") and "--self-test" not in step["run"]]
    assert len(enable) == 1 and lanes and enable[0] < lanes[0]
    assert "if" not in steps[enable[0]]
