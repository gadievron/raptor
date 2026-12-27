"""Exercise only owned CLI stubs for the sandbox disabled entry contract."""

import ast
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
STDIN_NODE = 'core/sandbox/tests/test_context_decision_pins.py::test_stdin_pipe_sentinels_are_exempt_from_fd_audit'
FD_CLASS = 'core/sandbox/tests/test_sandbox.py::TestFdIsolation'
FD_NODES: list[str] = ['core/sandbox/tests/test_sandbox.py::TestFdIsolation::test_close_fds_false_rejected', 'core/sandbox/tests/test_sandbox.py::TestFdIsolation::test_pass_fds_unix_socket_rejected', 'core/sandbox/tests/test_sandbox.py::TestFdIsolation::test_pass_fds_own_socketpair_half_accepted', 'core/sandbox/tests/test_sandbox.py::TestFdIsolation::test_pass_fds_pathname_socket_rejected_even_declared', 'core/sandbox/tests/test_sandbox.py::TestFdIsolation::test_pass_fds_pipe_accepted', 'core/sandbox/tests/test_sandbox.py::TestFdIsolation::test_pass_fds_invalid_fd_rejected', 'core/sandbox/tests/test_sandbox.py::TestFdIsolation::test_sandboxed_child_does_not_see_parent_fd', 'core/sandbox/tests/test_sandbox.py::TestFdIsolation::test_pass_fds_logged', 'core/sandbox/tests/test_sandbox.py::TestFdIsolation::test_custom_env_logged']


def _steps() -> list[dict]:
    workflow = Path(os.environ.get("OWNED_SANDBOX_WORKFLOW", str(ROOT / ".github/workflows/tests.yml")))
    value = load_mapping(workflow.read_text())["jobs"]["python-unit-tests-sandbox"]["steps"]
    assert isinstance(value, list)
    return value


def _run(tmp_path: Path, selection: str, mode: str = "success", bulk: int = 0,
         preexisting: str = "absent", fd_mode: str = "success",
         fd_preexisting: str = "absent", stdin_mode: str = "success",
         stdin_preexisting: str = "absent") -> tuple[subprocess.CompletedProcess[str], list[dict], dict[str, str]]:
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
    fd_absent = admitted / "sandbox-fd-absent-models.json"
    if fd_preexisting == "file":
        fd_absent.write_text("retained FD resource")
    elif fd_preexisting == "symlink":
        fd_absent.symlink_to(tmp_path / "missing-fd-target")
    stdin_absent = admitted / "sandbox-stdin-absent-models.json"
    if stdin_preexisting == "file":
        stdin_absent.write_text("retained stdin resource")
    elif stdin_preexisting == "symlink":
        stdin_absent.symlink_to(tmp_path / "missing-stdin-target")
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
        fd_nodes = [item for item in json.loads(os.environ["OWNED_FD_NODES"]) if item in sys.argv]
        fd = bool(fd_nodes) and sys.argv[sys.argv.index("-n") + 1] == "0"
        stdin = "core/sandbox/tests/test_context_decision_pins.py::test_stdin_pipe_sentinels_are_exempt_from_fd_audit" in sys.argv and sys.argv[sys.argv.index("-n") + 1] == "0"
        kind = "disabled" if fresh else "fd" if fd else "stdin" if stdin else "bulk"
        with open(os.environ["OWNED_LEDGER"], "a") as out:
            out.write(json.dumps({"pid": os.getpid(), "args": sys.argv[1:],
                "config": os.environ["RAPTOR_CONFIG"], "fresh": fresh, "kind": kind, "fd_nodes": fd_nodes if fd else [],
                "seconds": os.environ.get("RAPTOR_MAX_TEST_SECONDS"),
                "session": os.environ.get("RAPTOR_MAX_SESSION_SECONDS")}) + "\\n")
        if kind == "bulk":
            raise SystemExit(int(os.environ["OWNED_BULK"]))
        if fd:
            assert not os.path.lexists(os.environ["RAPTOR_CONFIG"])
            fd_mode = os.environ["OWNED_FD_MODE"]
            report = next(arg.split("=", 1)[1] for arg in sys.argv if arg.startswith("--junitxml="))
            suite = ET.Element("testsuite")
            if fd_mode not in ("zero", "missing"):
                for index, selector in enumerate(fd_nodes):
                    module, owner, name = selector.split("::")
                    case = ET.SubElement(suite, "testcase", classname=module.removesuffix(".py").replace("/", ".") + "." + owner,
                                         name="wrong" if index == 0 and fd_mode == "wrong" else name)
                    if index == 0 and fd_mode in ("failure", "error", "unexpected-skip"):
                        ET.SubElement(case, "skipped" if fd_mode == "unexpected-skip" else fd_mode)
                    if fd_mode == "original-skip" and name == "test_pass_fds_own_socketpair_half_accepted":
                        ET.SubElement(case, "skipped", message="SO_PEERCRED unavailable on this platform")
                    if index == 0 and fd_mode == "duplicate":
                        ET.SubElement(suite, "testcase", dict(case.attrib))
            if fd_mode != "missing":
                ET.ElementTree(suite).write(report)
            raise SystemExit(5 if fd_mode == "status5" else 3 if fd_mode == "nonzero" else 0)
        assert not os.path.lexists(os.environ["RAPTOR_CONFIG"])
        mode = os.environ["OWNED_STDIN_MODE"] if stdin else os.environ["OWNED_MODE"]
        report = next(arg.split("=", 1)[1] for arg in sys.argv if arg.startswith("--junitxml="))
        suite = ET.Element("testsuite")
        if mode not in ("zero", "missing"):
            classname = "core.sandbox.tests.test_context_decision_pins" if stdin else "core.sandbox.tests.test_sandbox.TestSandboxRun"
            name = "test_stdin_pipe_sentinels_are_exempt_from_fd_audit" if stdin else "test_disabled"
            case = ET.SubElement(suite, "testcase", classname=classname,
                                 name="wrong" if mode == "wrong" else name)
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
               OWNED_LEDGER=str(ledger), OWNED_MODE=mode, OWNED_BULK=str(bulk),
               OWNED_FD_NODES=json.dumps(FD_NODES), OWNED_FD_MODE=fd_mode,
               OWNED_STDIN_MODE=stdin_mode)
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
    if fd_preexisting == "file":
        assert fd_absent.read_text() == "retained FD resource"
    elif fd_preexisting == "symlink":
        assert fd_absent.is_symlink()
    else:
        assert not fd_absent.exists() and not fd_absent.is_symlink()
    if stdin_preexisting == "file":
        assert stdin_absent.read_text() == "retained stdin resource"
    elif stdin_preexisting == "symlink":
        assert stdin_absent.is_symlink()
    else:
        assert not stdin_absent.exists() and not stdin_absent.is_symlink()
    return result, rows, env


@pytest.mark.parametrize("selection", [NODE, NODE.rsplit("::", 1)[0], NODE.split("::")[0], "core/sandbox"])
def test_selected_case_has_one_fresh_exec_and_preserves_parent(tmp_path: Path, selection: str) -> None:
    result, rows, env = _run(tmp_path, selection)
    rows = [row for row in rows if row["kind"] not in {"fd", "stdin"}]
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
                            f"--deselect={NODE}",
                            *([f"--deselect={node}" for node in FD_NODES]
                              if selection in {NODE.split("::")[0], "core/sandbox"} else []),
                            *([f"--deselect={STDIN_NODE}"] if selection == "core/sandbox" else []),
                            f"--junitxml={tmp_path}/pytest-sandbox.xml"]
    assert (tmp_path / "pytest-sandbox-disabled.pid").read_text().strip() == str(fresh["pid"])


@pytest.mark.parametrize("mode", ["zero", "missing", "wrong", "duplicate", "failure", "error", "skipped", "nonzero", "status5"])
def test_fresh_refusals_do_not_suppress_bulk(tmp_path: Path, mode: str) -> None:
    result, rows, _ = _run(tmp_path, NODE.split("::")[0], mode)
    rows = [row for row in rows if row["kind"] != "fd"]
    assert result.returncode != 0
    assert [row["fresh"] for row in rows] == [True, False]


@pytest.mark.parametrize("status", [1, 5])
def test_original_bulk_nonzero_remains_nonzero(tmp_path: Path, status: int) -> None:
    result, rows, _ = _run(tmp_path, NODE.split("::")[0], bulk=status)
    rows = [row for row in rows if row["kind"] != "fd"]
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
    for name in ("pytest-sandbox-disabled.xml", "pytest-sandbox-disabled.pid", "guards-sandbox-disabled.json",
                 "pytest-sandbox-fd.xml", "pytest-sandbox-fd.pid", "guards-sandbox-fd.json"):
        assert paths.count("${{ runner.temp }}/" + name) == 1
    assert upload["if"] == "always()"


@pytest.mark.parametrize("selection,expected,bulk", [
    (FD_CLASS, FD_NODES, False),
    (FD_CLASS.split("::")[0], FD_NODES, True),
    (FD_CLASS + " owned_other.py", FD_NODES, True),
    (FD_NODES[0], FD_NODES[:1], False),
    (FD_NODES[0] + " " + FD_NODES[-1] + " owned_other.py", [FD_NODES[0], FD_NODES[-1]], True),
])
def test_fd_partition_is_one_exec_for_exact_selected_cells(tmp_path: Path, selection: str,
                                                          expected: list[str], bulk: bool) -> None:
    result, rows, env = _run(tmp_path, selection)
    assert result.returncode == 0, result.stderr
    fds = [row for row in rows if row["kind"] == "fd"]
    assert len(fds) == 1
    fd = fds[0]
    assert fd["fd_nodes"] == expected
    assert fd["args"] == ["-m", "pytest", "-n", "0", *expected,
        f"--basetemp={env['PYTEST_DEBUG_TEMPROOT']}/sandbox-fd",
        f"--junitxml={tmp_path}/pytest-sandbox-fd.xml"]
    assert fd["config"] == f"{env['RAPTOR_CI_TEMP_ROOT']}/sandbox-fd-absent-models.json"
    assert fd["seconds"] == "10" and fd["session"] == "300"
    assert len({row["pid"] for row in rows}) == len(rows)
    assert (tmp_path / "pytest-sandbox-fd.pid").read_text().strip() == str(fd["pid"])
    bulks = [row for row in rows if row["kind"] == "bulk"]
    assert len(bulks) == int(bulk)
    if bulk:
        assert bulks[0]["config"] == env["RAPTOR_CONFIG"]
        assert bulks[0]["args"] == ["-m", "pytest", "-n", "2", "--dist", "loadfile", *selection.split(),
            f"--deselect={NODE}", *[f"--deselect={node}" for node in expected],
            f"--junitxml={tmp_path}/pytest-sandbox.xml"]


@pytest.mark.parametrize("mode", ["missing", "zero", "duplicate", "wrong", "failure", "error",
                                  "unexpected-skip", "nonzero", "status5"])
def test_fd_report_refusals_preserve_remaining_bulk(tmp_path: Path, mode: str) -> None:
    result, rows, _ = _run(tmp_path, FD_CLASS + " owned_other.py", fd_mode=mode)
    assert result.returncode != 0
    assert [row["kind"] for row in rows] == ["fd", "bulk"]
    assert rows[0]["fd_nodes"] == FD_NODES
    if mode in {"nonzero", "status5"}:
        assert result.returncode == (3 if mode == "nonzero" else 5)


@pytest.mark.parametrize("status", [1, 5])
def test_fd_success_does_not_hide_bulk_failure(tmp_path: Path, status: int) -> None:
    result, rows, _ = _run(tmp_path, FD_CLASS + " owned_other.py", bulk=status)
    assert result.returncode == status
    assert [row["kind"] for row in rows] == ["fd", "bulk"]


@pytest.mark.parametrize("kind", ["file", "symlink"])
def test_fd_existing_config_leaf_is_refused_without_mutation(tmp_path: Path, kind: str) -> None:
    result, rows, _ = _run(tmp_path, FD_CLASS + " owned_other.py", fd_preexisting=kind)
    assert result.returncode != 0
    assert [row["kind"] for row in rows] == ["bulk"]
    assert not (tmp_path / "pytest-sandbox-fd.pid").exists()


def test_only_original_socketpair_skip_follows_actual_constant(tmp_path: Path) -> None:
    import socket

    result, rows, _ = _run(tmp_path, FD_CLASS, fd_mode="original-skip")
    assert (result.returncode == 0) == (not hasattr(socket, "SO_PEERCRED"))
    assert [row["kind"] for row in rows] == ["fd"]


def test_fd_source_roster_and_original_skip_remain_literal() -> None:
    module = FD_CLASS.split("::")[0]
    tree = ast.parse((ROOT / module).read_bytes())
    owner = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "TestFdIsolation")
    methods = [node for node in owner.body if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")]
    assert [FD_CLASS + "::" + node.name for node in methods] == FD_NODES
    assert len(FD_NODES) == len(set(FD_NODES)) == 9
    assert not any(isinstance(marker, ast.Call) and ast.unparse(marker.func) == "pytest.mark.parametrize"
                   for method in methods for marker in method.decorator_list)
    socketpair = next(node for node in methods if node.name == "test_pass_fds_own_socketpair_half_accepted")
    conditions = [node for node in ast.walk(socketpair) if isinstance(node, ast.If)
                  and ast.unparse(node.test) == "not hasattr(_socket, 'SO_PEERCRED')"]
    assert len(conditions) == 1
    assert ast.unparse(conditions[0].body[0]) == "self.skipTest('SO_PEERCRED unavailable on this platform')"



@pytest.mark.parametrize("selection,kinds", [
    (STDIN_NODE, ["stdin"]),
    (STDIN_NODE + " " + STDIN_NODE, ["stdin"]),
    (STDIN_NODE.split("::")[0], ["stdin", "bulk"]),
    ("core/sandbox", ["disabled", "fd", "stdin", "bulk"]),
    (FD_CLASS + " " + STDIN_NODE, ["fd", "stdin"]),
    (STDIN_NODE + " owned_other.py", ["stdin", "bulk"]),
])
def test_stdin_selection_is_separate_once_and_preserves_every_other_partition(
        tmp_path: Path, selection: str, kinds: list[str]) -> None:
    result, rows, env = _run(tmp_path, selection)
    assert result.returncode == 0, result.stderr
    assert [row["kind"] for row in rows] == kinds
    assert len({row["pid"] for row in rows}) == len(rows)
    stdin = next(row for row in rows if row["kind"] == "stdin")
    assert stdin["args"] == ["-m", "pytest", "-n", "0", STDIN_NODE,
        f"--basetemp={env['PYTEST_DEBUG_TEMPROOT']}/sandbox-stdin",
        f"--junitxml={tmp_path}/pytest-sandbox-stdin.xml"]
    assert stdin["config"] == f"{env['RAPTOR_CI_TEMP_ROOT']}/sandbox-stdin-absent-models.json"
    assert stdin["seconds"] == "10" and stdin["session"] == "300"
    assert (tmp_path / "pytest-sandbox-stdin.pid").read_text().strip() == str(stdin["pid"])
    for row in rows:
        if row["kind"] == "bulk":
            assert row["config"] == env["RAPTOR_CONFIG"]
            assert row["args"] == ["-m", "pytest", "-n", "2", "--dist", "loadfile", *selection.split(),
                f"--deselect={NODE}",
                *([f"--deselect={node}" for node in FD_NODES] if selection == "core/sandbox" else []),
                f"--deselect={STDIN_NODE}", f"--junitxml={tmp_path}/pytest-sandbox.xml"]


@pytest.mark.parametrize("mode,status", [("zero", 1), ("missing", 1), ("wrong", 1),
    ("duplicate", 1), ("failure", 1), ("error", 1), ("skipped", 1), ("nonzero", 3), ("status5", 5)])
def test_stdin_report_refusal_preserves_remaining_bulk(
        tmp_path: Path, mode: str, status: int) -> None:
    result, rows, env = _run(tmp_path, STDIN_NODE.split("::")[0], stdin_mode=mode)
    assert result.returncode == status
    assert [row["kind"] for row in rows] == ["stdin", "bulk"]
    assert rows[-1]["config"] == env["RAPTOR_CONFIG"]
    assert rows[-1]["args"].count(f"--deselect={STDIN_NODE}") == 1


@pytest.mark.parametrize("kind", ["file", "symlink"])
def test_stdin_existing_locator_refuses_without_mutation_and_keeps_bulk(
        tmp_path: Path, kind: str) -> None:
    result, rows, env = _run(tmp_path, STDIN_NODE.split("::")[0], stdin_preexisting=kind)
    assert result.returncode == 1
    assert [row["kind"] for row in rows] == ["bulk"]
    assert rows[0]["config"] == env["RAPTOR_CONFIG"]
    assert "sandbox stdin input must be an absent models path" in result.stderr


@pytest.mark.parametrize("status", [3, 5, 17])
def test_stdin_success_keeps_bulk_failure_status(tmp_path: Path, status: int) -> None:
    result, rows, _ = _run(tmp_path, STDIN_NODE.split("::")[0], bulk=status)
    assert result.returncode == status
    assert [row["kind"] for row in rows] == ["stdin", "bulk"]


def test_stdin_reports_are_explicit_and_unrelated_selection_stays_bulk(tmp_path: Path) -> None:
    result, rows, env = _run(tmp_path, "owned_unrelated.py")
    assert result.returncode == 0
    assert [row["kind"] for row in rows] == ["bulk"]
    assert rows[0]["config"] == env["RAPTOR_CONFIG"]
    upload = next(step for step in _steps() if step.get("name") == "Upload specialty test results")
    paths = upload["with"]["path"].splitlines()
    for name in ("pytest-sandbox-stdin.xml", "pytest-sandbox-stdin.pid", "guards-sandbox-stdin.json"):
        assert paths.count("${{ runner.temp }}/" + name) == 1
