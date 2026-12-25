"""Exercise only owned CLI stubs for the sandbox disabled entry contract."""

import json
import os
from pathlib import Path
import subprocess
import sys
import textwrap

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / ".github/scripts"))
from ci_workflow_yaml import load_mapping

NODE = "core/sandbox/tests/test_sandbox.py::TestSandboxRun::test_disabled"


def _steps() -> list[dict]:
    workflow = Path(os.environ.get("OWNED_SANDBOX_WORKFLOW", str(ROOT / ".github/workflows/tests.yml")))
    value = load_mapping(workflow.read_text())["jobs"]["python-unit-tests-sandbox"]["steps"]
    assert isinstance(value, list)
    return value


def _run(tmp_path: Path, selection: str, mode: str = "success", bulk: int = 0,
         preexisting: str = "absent") -> tuple[subprocess.CompletedProcess[str], list[dict], dict[str, str]]:
    steps = _steps()
    run = next(step["run"] for step in steps if step.get("name") == "Run sandbox tests")
    tools = tmp_path / "tools"
    tools.mkdir()
    venv = tmp_path / "venv"
    (venv / "bin").mkdir(parents=True)
    (venv / "bin/activate").write_text(":\n")
    admitted = tmp_path / "owned-resource-data"
    admitted.mkdir()
    pytest_root = tmp_path / "pytest-data"
    pytest_root.mkdir()
    absent = admitted / "sandbox-disabled-absent-models.json"
    if preexisting == "file":
        absent.write_text("retained")
    elif preexisting == "symlink":
        absent.symlink_to(tmp_path / "missing-target")
    parent_config = tmp_path / "parent-models.json"
    parent_config.write_text("retained parent resource")
    ledger = tmp_path / "ledger.jsonl"
    fake = tools / "python"
    fake.write_text(f"#!{sys.executable}\n" + textwrap.dedent('''
        import json, os, sys
        import xml.etree.ElementTree as ET
        if sys.argv[1] == "-":
            os.execv(sys.executable, [sys.executable, *sys.argv[1:]])
        if sys.argv[1] == ".github/scripts/pytest_workers.py":
            print("2")
            raise SystemExit(0)
        assert sys.argv[1:3] == ["-m", "pytest"]
        node = "core/sandbox/tests/test_sandbox.py::TestSandboxRun::test_disabled"
        fresh = node in sys.argv and sys.argv[sys.argv.index("-n") + 1] == "0"
        with open(os.environ["OWNED_LEDGER"], "a") as out:
            out.write(json.dumps({"pid": os.getpid(), "args": sys.argv[1:],
                "config": os.environ["RAPTOR_CONFIG"], "fresh": fresh,
                "seconds": os.environ.get("RAPTOR_MAX_TEST_SECONDS"),
                "session": os.environ.get("RAPTOR_MAX_SESSION_SECONDS")}) + "\\n")
        if not fresh:
            raise SystemExit(int(os.environ["OWNED_BULK"]))
        assert not os.path.lexists(os.environ["RAPTOR_CONFIG"])
        mode = os.environ["OWNED_MODE"]
        report = next(arg.split("=", 1)[1] for arg in sys.argv if arg.startswith("--junitxml="))
        suite = ET.Element("testsuite")
        if mode not in ("zero", "missing"):
            case = ET.SubElement(suite, "testcase", classname="core.sandbox.tests.test_sandbox.TestSandboxRun",
                                 name="wrong" if mode == "wrong" else "test_disabled")
            if mode in ("failure", "error", "skipped"):
                ET.SubElement(case, mode)
            if mode == "duplicate":
                ET.SubElement(suite, "testcase", classname=case.get("classname"), name=case.get("name"))
        if mode != "missing":
            ET.ElementTree(suite).write(report)
        raise SystemExit(5 if mode == "status5" else 3 if mode == "nonzero" else 0)
    '''))
    fake.chmod(0o700)
    env = dict(os.environ, PATH=str(tools) + os.pathsep + os.defpath,
               VENV_PATH=str(venv), RUNNER_TEMP=str(tmp_path), RAPTOR_CONFIG=str(parent_config),
               RAPTOR_CI_TEMP_ROOT=str(admitted), PYTEST_DEBUG_TEMPROOT=str(pytest_root),
               RAPTOR_PYTEST_GUARD_ATTEMPT="owned-attempt", SANDBOX_FILES=selection,
               OWNED_LEDGER=str(ledger), OWNED_MODE=mode, OWNED_BULK=str(bulk))
    result = subprocess.run(["bash", "-e", "-c", run], env=env, capture_output=True, text=True, timeout=5)
    rows = [json.loads(line) for line in ledger.read_text().splitlines()] if ledger.exists() else []
    assert parent_config.read_text() == "retained parent resource"
    assert env["RAPTOR_CONFIG"] == str(parent_config)
    if preexisting == "file":
        assert absent.read_text() == "retained"
    elif preexisting == "symlink":
        assert absent.is_symlink()
    else:
        assert not absent.exists() and not absent.is_symlink()
    return result, rows, env


@pytest.mark.parametrize("selection", [NODE, NODE.rsplit("::", 1)[0], NODE.split("::")[0], "core/sandbox"])
def test_selected_case_has_one_fresh_exec_and_preserves_parent(tmp_path: Path, selection: str) -> None:
    result, rows, env = _run(tmp_path, selection)
    assert result.returncode == 0, result.stderr
    assert [row["fresh"] for row in rows] == ([True] if selection == NODE else [True, False])
    assert len({row["pid"] for row in rows}) == len(rows)
    fresh = rows[0]
    assert fresh["args"] == ["-m", "pytest", "-n", "0", NODE,
        f"--basetemp={env['PYTEST_DEBUG_TEMPROOT']}/sandbox-disabled",
        f"--junitxml={tmp_path}/pytest-sandbox-disabled.xml"]
    assert fresh["seconds"] == "10" and fresh["session"] == "300"
    assert fresh["config"] == f"{env['RAPTOR_CI_TEMP_ROOT']}/sandbox-disabled-absent-models.json"
    if selection != NODE:
        bulk = rows[1]
        assert bulk["config"] == env["RAPTOR_CONFIG"]
        assert bulk["args"] == ["-m", "pytest", "-n", "2", "--dist", "loadfile", selection,
                            f"--deselect={NODE}", f"--junitxml={tmp_path}/pytest-sandbox.xml"]
    assert (tmp_path / "pytest-sandbox-disabled.pid").read_text().strip() == str(fresh["pid"])


@pytest.mark.parametrize("mode", ["zero", "missing", "wrong", "duplicate", "failure", "error", "skipped", "nonzero", "status5"])
def test_fresh_refusals_do_not_suppress_bulk(tmp_path: Path, mode: str) -> None:
    result, rows, _ = _run(tmp_path, NODE.split("::")[0], mode)
    assert result.returncode != 0
    assert [row["fresh"] for row in rows] == [True, False]


@pytest.mark.parametrize("status", [1, 5])
def test_original_bulk_nonzero_remains_nonzero(tmp_path: Path, status: int) -> None:
    result, rows, _ = _run(tmp_path, NODE.split("::")[0], bulk=status)
    assert result.returncode == status
    assert len(rows) == 2


@pytest.mark.parametrize("kind", ["file", "symlink"])
def test_existing_config_locator_is_refused_without_mutation(tmp_path: Path, kind: str) -> None:
    result, rows, _ = _run(tmp_path, NODE, preexisting=kind)
    assert result.returncode != 0
    assert rows == []


def test_unrelated_selection_has_no_fresh_entry(tmp_path: Path) -> None:
    result, rows, _ = _run(tmp_path, "owned_unrelated.py")
    assert result.returncode == 0
    assert [row["fresh"] for row in rows] == [False]
    assert not (tmp_path / "pytest-sandbox-disabled.pid").exists()


def test_provider_precedes_python_and_reports_are_retained() -> None:
    steps = _steps()
    provider = [index for index, step in enumerate(steps) if step.get("uses") == "./.github/actions/ci-safe-temp"]
    assert provider == [1]
    assert steps[1]["if"] == "runner.os == 'Linux'"
    assert "env" not in steps[1]
    upload = next(step for step in steps if step.get("name") == "Upload specialty test results")
    paths = upload["with"]["path"].splitlines()
    for name in ("pytest-sandbox-disabled.xml", "pytest-sandbox-disabled.pid", "guards-sandbox-disabled.json"):
        assert paths.count("${{ runner.temp }}/" + name) == 1
    assert upload["if"] == "always()"
