"""What a user reads about a Semgrep that was stopped, with real stand-in programs."""
import importlib.util
import json
import signal
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from core.reporting.scan_coverage import scan_gaps
from core.reporting.scanner_failures import (
    MORE_PROCESSOR_TIME,
    SEE_ABOVE,
    after_semgrep_failure,
    codeql_failure,
    how_it_ended,
)
from packages.semgrep.runner import run_rule
from packages.semgrep.runtime import SnapRuntime

_spec = importlib.util.spec_from_file_location(
    "static_analysis_scanner_stopped", Path(__file__).parent.parent / "scanner.py")
scanner = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(scanner)

_SARIF = json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Semgrep OSS"}}, "results": [
    {"ruleId": "r", "message": {"text": "m"}, "locations": [{"physicalLocation": {
        "artifactLocation": {"uri": "app.py"}, "region": {"startLine": 1}}}]}]}]})
_JSON = json.dumps({"version": "1.150.0", "errors": [], "paths": {"scanned": ["app.py"]}, "results": [
    {"check_id": "r", "path": "app.py", "start": {"line": 1, "col": 1}, "end": {"line": 1, "col": 2},
     "extra": {"message": "m", "severity": "WARNING", "metadata": {}}}]})
_XCPU = f"kill -{int(signal.SIGXCPU)} $$"
_CORE = f"echo 'semgrep-core exit code: -{int(signal.SIGXCPU)}' >&2; echo 'Error: no output' >&2; exit 2"
_USED_UP = "it used up the processor time that the sandbox allows, not its time limit"


@pytest.fixture(params=["program", "snap"])
def scan(request, tmp_path, monkeypatch):
    """One rule pack of a scan: did it succeed, how many findings, and the reason in the summary."""
    whole = _JSON if request.param == "snap" else _SARIF
    program, target, out = tmp_path / "semgrep", tmp_path / "target", tmp_path / "out"
    target.mkdir(exist_ok=True)
    out.mkdir()
    runtime = SimpleNamespace(command_prefix=("/bin/sh", str(program)), version="1.150.0")
    runtime.validate_output_version = lambda *a, **kw: SnapRuntime.validate_output_version(runtime, *a, **kw)
    monkeypatch.setattr(scanner, "_semgrep_program", lambda: str(program))
    monkeypatch.setattr(scanner.semgrep_pkg, "scope_isolation_available", lambda _program: True)
    monkeypatch.setattr(scanner.semgrep_pkg, "resolve_snap_runtime",
                        lambda _program: runtime if request.param == "snap" else None)

    def launch(_cmd, timeout=None, **_options):
        done = subprocess.run(["/bin/sh", str(program)], capture_output=True, text=True, timeout=timeout, check=False)
        return done.returncode, done.stdout, done.stderr
    monkeypatch.setattr(scanner, "run", launch)

    def run(ending, output="", timeout=30):
        text = {"half": whole[:len(whole) // 2], "whole": whole}.get(output, "")
        program.write_text(f"cat <<'X'\n{text}\nX\n{ending}\n")
        sarif, success = scanner.run_single_semgrep("pack", str(tmp_path / "rules"), target, out, timeout)
        try:
            found = len(json.loads(Path(sarif).read_text())["runs"][0]["results"])
        except (ValueError, LookupError):
            found = 0
        return success, found, scanner._semgrep_failure_reason(["pack"], out)["text"]
    return run


@pytest.mark.parametrize("ending", [_XCPU, f"exit {128 + signal.SIGXCPU}", _CORE])
@pytest.mark.parametrize(("output", "findings"), [("", 0), ("half", 0), ("whole", 1)])
def test_a_scan_names_the_used_up_processor_time(scan, ending, output, findings):
    success, found, reason = scan(ending, output)
    assert (success, found) == (False, findings)
    assert _USED_UP in reason


@pytest.mark.parametrize(("code", "messages", "said"), [
    (2, "[ERROR] cannot read 'src/semgrep-core exit code: -24.py': Permission denied", "Permission denied"),
    (4, "Error: invalid rule\n   3 | pattern: \"semgrep-core exit code: -24\"", "invalid rule"),
    (7, "invalid rule semgrep-core exit code: -24, missing severity", "missing severity"),
    (2, "semgrep-core exit code: 2\n--- semgrep-core stderr ---\nsemgrep-core exit code: -24\nError: bad rule", "bad rule"),
    (255, "cannot start: license expired", "license expired"),
])
def test_other_failures_keep_their_own_reason(scan, rule, code, messages, said):
    ending = f"cat >&2 <<'Y'\n{messages}\nY\nexit {code}"
    for reason in (scan(ending)[2], rule(ending).errors[0]):
        assert said in reason and "stopped by signal" not in reason


@pytest.mark.parametrize("line", ["\x1b[37msemgrep-core exit code: -24\n", "semgrep-core exit code: -24\r\n"])
def test_the_exit_line_is_read_with_colours_and_windows_line_ends(line):
    assert _USED_UP in scanner.semgrep_stopped(2, f"Error while matching: x\n{line}semgrep-core command: y\n")


def test_a_single_rule_keeps_the_messages_of_a_stopped_semgrep(rule):
    error = rule("echo 'Out of memory in worker' >&2; kill -9 $$").errors[0]
    assert "stopped by signal 9" in error and "Out of memory in worker" in error


@pytest.mark.parametrize(("text", "quoted", "named"), [
    (how_it_ended(-signal.SIGXCPU), False, True), (how_it_ended(-signal.SIGXCPU), True, False),
    (how_it_ended(-signal.SIGKILL), False, False)])
def test_the_next_step_names_the_setting_only_after_a_processor_time_stop(text, quoted, named):
    metrics = {"semgrep_failed_packs": ["pack"], "semgrep_failure_reason": {"text": text, "quoted": quoted}}
    steps = [after_semgrep_failure(metrics), *(step for what, step in scan_gaps(metrics) if "failed" in what)]
    assert len(steps) == 2
    assert all((step == MORE_PROCESSOR_TIME) is named and "again" in step for step in steps)
    assert (codeql_failure(None, -signal.SIGXCPU, "")[1], codeql_failure(None, 2, "")[1]) == (
        MORE_PROCESSOR_TIME, SEE_ABOVE)


def test_a_scan_names_its_time_limit(scan):
    success, _found, reason = scan("exec sleep 20", timeout=1)
    assert not success
    assert "timed out after 1 seconds" in reason and "processor time" not in reason


def test_output_that_cannot_be_read_is_still_named_after_an_ordinary_end(scan):
    success, _found, reason = scan("exit 0", "half")
    assert not success and "stopped by signal" not in reason


def test_ctrl_c_ends_the_scan(scan, monkeypatch):
    def interrupted(*_args, **_options):
        raise KeyboardInterrupt
    monkeypatch.setattr(scanner, "run", interrupted)
    with pytest.raises(KeyboardInterrupt):
        scan("exit 0")


@pytest.fixture
def rule(tmp_path, monkeypatch):
    """One rule without a scan around it."""
    program, target = tmp_path / "single-semgrep", tmp_path / "target"
    target.mkdir(exist_ok=True)
    monkeypatch.setattr("packages.semgrep.runner.is_available", lambda *_a, **_kw: True)

    def run(ending, output="", timeout=30):
        text = {"half": _SARIF[:len(_SARIF) // 2], "whole": _SARIF}.get(output, "")
        program.write_text(f"cat <<'X'\n{text}\nX\n{ending}\n")

        def launch(_cmd, **options):
            return subprocess.run(["/bin/sh", str(program)], check=False, **options)
        return run_rule(target, str(tmp_path / "rules"), timeout=timeout, subprocess_runner=launch)
    return run


@pytest.mark.parametrize("ending", [_XCPU, _CORE])
@pytest.mark.parametrize("output", ["", "half", "whole"])
def test_a_single_rule_names_the_used_up_processor_time_first(rule, ending, output):
    result = rule(ending, output)
    assert not result.ok
    assert result.errors[0].startswith("semgrep exited with code ") and _USED_UP in result.errors[0]


def test_a_single_rule_names_its_time_limit(rule):
    result = rule("exec sleep 20", timeout=1)
    assert result.timed_out and result.errors == ["Timeout after 1s"]
