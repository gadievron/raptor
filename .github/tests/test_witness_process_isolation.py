"""Exercise the workflow's fresh witness processes and exact result checks."""
from pathlib import Path
import json
import os
import subprocess
import textwrap

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
MODULE = "core/witness/tests/test_provenance_default_reader_lifetime.py"
FUZZ_NODE = "packages/fuzzing/tests/test_witness_adapter.py::test_round_trip_through_witness_store"
NAMES = (
    "test_original_known_witness_key_still_mints_after_monotonic_seal",
    "test_dynamic_opaque_witness_reader_is_not_entered_after_seal",
    "test_dynamic_delegating_witness_reader_remains_used_before_seal",
    "test_unpublished_witness_identity_is_refused_after_seal[new]",
    "test_unpublished_witness_identity_is_refused_after_seal[replacement]",
    "test_symlink_witness_key_refuses_without_rekey",
    "test_permissive_witness_key_refuses_without_rekey[388]",
    "test_permissive_witness_key_refuses_without_rekey[416]",
    "test_permissive_witness_key_refuses_without_rekey[432]",
)


import importlib
import sys
from unittest.mock import patch as _source_path

with _source_path.object(sys, "path", [str(ROOT / ".github/scripts"), *sys.path]):
    SOURCE = importlib.import_module("ci_workflow_yaml")
assert SOURCE.__file__ is not None
assert Path(SOURCE.__file__).resolve() == (ROOT / ".github/scripts/ci_workflow_yaml.py").resolve()


def _steps(workflow):
    payload = yaml.safe_load((ROOT / ".github/workflows" / workflow).read_text())
    job = "shuffled-fast" if workflow == "nightly_shuffled.yml" else "python-unit-tests-fast"
    items = payload["jobs"][job]["steps"]
    for item in items:
        if "run" in item:
            item["run"] = SOURCE.bulk_selection_source(ROOT, item["run"])
    return items


def _run_route(tmp_path, workflow, *, affected=True, fault="", fault_target="old"):
    steps = _steps(workflow)
    route, = (step for step in steps if step.get("id") == "witness_fresh_tests")
    script = route["run"].replace("${{ github.run_id }}", "123").replace("${{ matrix.iteration }}", "1")
    venv = tmp_path / "venv"
    (venv / "bin").mkdir(parents=True)
    (venv / "bin/activate").write_text(":\n")
    shim = venv / "bin/python"
    shim.write_text("#!/usr/bin/python3\n" + textwrap.dedent('''\
        import json, os, sys
        from pathlib import Path
        import xml.etree.ElementTree as ET
        if sys.argv[1] == "-":
            os.execv(sys.executable, [sys.executable, *sys.argv[1:]])
        args = sys.argv[1:]
        assert args[:2] == ["-m", "pytest"]
        assert args[args.index("-n") + 1] == "0"
        assert "core.testing.llm_tripwire" in args
        assert os.environ["RAPTOR_MAX_TEST_SECONDS"] == "10"
        assert os.environ["RAPTOR_MAX_SESSION_SECONDS"] == "300"
        selector, = [arg for arg in args if "::" in arg]
        module, name = selector.split("::")
        report, = [arg.split("=", 1)[1] for arg in args if arg.startswith("--junitxml=")]
        log = Path(os.environ["ROUTE_LOG"])
        with log.open("a") as stream:
            stream.write(json.dumps({"selector": selector, "pid": os.getpid()}) + "\\n")
        first = selector == os.environ["ROUTE_FAULT_NODE"]
        fault = os.environ.get("ROUTE_FAULT", "") if first else ""
        if fault == "missing":
            raise SystemExit(0)
        suite = ET.Element("testsuite")
        case = ET.SubElement(suite, "testcase", classname=module[:-3].replace("/", "."), name=name)
        if fault == "skip":
            ET.SubElement(case, "skipped")
        if fault == "duplicate":
            ET.SubElement(suite, "testcase", classname=case.get("classname"), name=name)
        if fault == "wrong-node":
            case.set("name", "unrelated")
        if fault == "wrong-class":
            case.set("classname", "packages.llm_analysis.tests.test_witness_adapter")
        if fault == "child-error":
            ET.SubElement(case, "failure")
        ET.ElementTree(suite).write(report)
        raise SystemExit(17 if fault == "child-error" else 0)
    '''))
    shim.chmod(0o700)
    output = tmp_path / "github-output"
    log = tmp_path / "calls.jsonl"
    env = {**os.environ, "PATH": str(venv / "bin") + os.pathsep + os.environ["PATH"],
           "VENV_PATH": str(venv), "RUNNER_TEMP": str(tmp_path), "GITHUB_OUTPUT": str(output),
           "TEST_FILES": MODULE if affected else "core/audit/tests/test_other.py",
           "ROUTE_LOG": str(log), "ROUTE_FAULT": fault, "ROUTE_FAULT_NODE": FUZZ_NODE if fault_target == "fuzz" else MODULE + "::" + NAMES[0]}
    result = subprocess.run(["bash", "-e", "-o", "pipefail"], input=script,
                            text=True, capture_output=True, env=env, timeout=15)
    calls = [json.loads(row) for row in log.read_text().splitlines()] if log.exists() else []
    return result, calls, output


@pytest.mark.parametrize("workflow", ["tests.yml", "nightly_shuffled.yml"])
def test_witness_route_runs_each_expanded_case_once_in_its_own_process(tmp_path, workflow):
    result, calls, _ = _run_route(tmp_path, workflow)
    assert result.returncode == 0, result.stderr
    expected = [MODULE + "::" + name for name in NAMES] + ([FUZZ_NODE] if workflow == "nightly_shuffled.yml" else [])
    assert [row["selector"] for row in calls] == expected
    assert len({row["pid"] for row in calls}) == len(expected)


def test_unaffected_batch_does_not_run_witness_controls(tmp_path):
    result, calls, output = _run_route(tmp_path, "tests.yml", affected=False)
    assert result.returncode == 0 and not calls
    assert output.read_text() == "selected=false\n"


@pytest.mark.parametrize("fault", ["child-error", "missing", "skip", "duplicate", "wrong-node", "wrong-class"])
@pytest.mark.parametrize("workflow,fault_target", [("tests.yml", "old"), ("nightly_shuffled.yml", "old"), ("nightly_shuffled.yml", "fuzz")])
def test_witness_route_rejects_failed_or_incomplete_evidence(tmp_path, fault, workflow, fault_target):
    result, calls, _ = _run_route(tmp_path, workflow, fault=fault, fault_target=fault_target)
    assert result.returncode == (17 if fault == "child-error" else 1)
    assert len(calls) == (10 if workflow == "nightly_shuffled.yml" else 9)  # A failed case does not silently drop later original cases.


def test_shared_worker_routes_exclude_witness_module_and_retain_reports():
    for workflow in ("tests.yml", "nightly_shuffled.yml"):
        steps = _steps(workflow)
        bulk, = (step for step in steps if step.get("id") == "fast_tests" or
                 step["name"].startswith("Shuffled default-tier tests"))
        assert "--deselect=" + MODULE in bulk["run"]
        if workflow == "nightly_shuffled.yml":
            assert bulk["run"].count("--deselect=" + FUZZ_NODE) == 1
        if workflow == "tests.yml":
            assert '"${witness_deselect[@]}" $TEST_FILES' in bulk["run"]
        upload, = (step for step in steps if step["name"] == "Upload process-isolated witness reader results")
        assert upload["with"]["if-no-files-found"] == "error"
        assert "pytest-witness-fresh-*.xml" in upload["with"]["path"]
        assert "pytest-witness-fresh-pids.txt" in upload["with"]["path"]
    nightly = _steps("nightly_shuffled.yml")
    census, = (step for step in nightly if step["name"].startswith("Check default-tier skip count"))
    assert 'for index in {0..9}' in census["run"]
    assert 'pytest-witness-fresh-${index}.xml' in census["run"]
