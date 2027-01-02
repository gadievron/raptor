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
    PACK_NOT_FOUND,
    SEE_ABOVE,
    after_semgrep_failure,
    codeql_failure,
    how_it_ended,
    semgrep_failure_reason,
    telling_line,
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
    assert reason == "Semgrep timed out after 1 seconds" and "processor time" not in reason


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


_NO_METRICS = ("Not sending pseudonymous metrics since metrics are configured to OFF, registry usage is True, "
               "and login status is False")
_NOT_FOUND = "Failed to download configuration from https://semgrep.dev/c/p/some-pack HTTP 404."
_INVALID = "invalid configuration file found (1 configs were invalid)"


def _failed_pack(folder, code, log, errors):
    (folder / "semgrep_pack.exit").write_text(str(code))
    (folder / "semgrep_pack.stderr.log").write_text(log)
    (folder / "semgrep_pack.json").write_text(json.dumps({"errors": errors}))
    return {"semgrep_failed_packs": ["pack"], "semgrep_failure_reason": scanner._semgrep_failure_reason(["pack"], folder)}


def _error(message, level="error"):
    return {"code": 2, "level": level, "type": "SemgrepError", "message": message}


@pytest.mark.parametrize(("log", "errors", "said"), [
    ("", [_error("unused option", "warn"), _error(_INVALID), _error(_NOT_FOUND)], f'Semgrep says: "{_NOT_FOUND}"'),
    ("Error: the disk is full\n", [_error("bad rule:\n  foo(")], 'Semgrep says: "bad rule: foo("'),
    ("Error: the disk is full\n", [_error(_INVALID)], 'Semgrep says: "Error: the disk is full"'),
    ("", [_error(_INVALID)], f'Semgrep says: "{_INVALID}"'),
    ("", [None, _error(5), {"message": "no level"}], "Reason: Semgrep ended with exit code 7 and gave no message"),
    ("", "damaged", "Reason: Semgrep ended with exit code 7 and gave no message"),
    ("requests.exceptions.ProxyError: HTTPSConnectionPool(host='semgrep.dev', port=443): Max retries exceeded\n", [],
     "Reason: Semgrep could not connect to semgrep.dev"),
])
def test_a_failed_pack_names_the_cause(tmp_path, log, errors, said):
    metrics = _failed_pack(tmp_path, 7, f"{log}{_NO_METRICS}\n", errors)
    assert semgrep_failure_reason(metrics).startswith(f"{said} (log: ")


def test_a_hostile_message_is_bounded_and_escaped(tmp_path):
    shown = semgrep_failure_reason(_failed_pack(tmp_path, 2, "", [_error("bad \x1b[2J" + "x" * 10**6)]))
    assert "bad " in shown and "\x1b" not in shown and len(shown) < 1000


def test_a_pack_that_is_gone_is_not_to_be_tried_again(tmp_path):
    assert after_semgrep_failure(_failed_pack(tmp_path, 7, "", [_error(_NOT_FOUND)])) == PACK_NOT_FOUND
    other = _error(_NOT_FOUND.replace("404", "503"))
    assert after_semgrep_failure(_failed_pack(tmp_path, 7, "", [other])) == SEE_ABOVE


def test_lines_that_semgrep_always_prints_are_no_reason():
    option = "[00.95][WARNING]: !!! You're using one or more options starting with '--x-'."
    assert telling_line(f"{option}\n{_NO_METRICS}\n") == ""
    assert telling_line(f"no space left\n{_NO_METRICS}\n") == "no space left"


def test_results_of_an_earlier_scan_give_no_reason(scan, tmp_path):
    (tmp_path / "out" / "semgrep_pack.json").write_text(json.dumps({"errors": [_error("old")]}))
    assert "old" not in scan("echo 'Error: new' >&2; exit 2")[2]


def test_two_packs_that_are_gone_have_the_same_reason(tmp_path):
    for name in ("one", "two"):
        _failed_pack(tmp_path, 7, "", [_error(_NOT_FOUND.replace("some-pack", name))])
        for file in list(tmp_path.glob("semgrep_pack.*")):
            file.rename(file.with_name(file.name.replace("pack", name)))
    reason = scanner._semgrep_failure_reason(["one", "two"], tmp_path)
    assert (reason["other_reasons"], "/c/p/one HTTP 404" in reason["text"]) == (0, True)


@pytest.mark.parametrize("scan", ["program"], indirect=True)
def test_the_log_has_an_error_that_only_the_results_name(scan, tmp_path):
    results = tmp_path / "out" / "semgrep-child" / "semgrep_pack.json"
    text = json.dumps({"errors": [_error(_NOT_FOUND)]})
    assert scan(f"echo '{_NO_METRICS}' >&2; echo '{text}' > {results}; exit 7", "whole")[2] == _NOT_FOUND
    log = (tmp_path / "out" / "semgrep_pack.stderr.log").read_text()
    assert log == f"{_NO_METRICS}\n{_NOT_FOUND}\n"


@pytest.mark.parametrize("scan", ["program"], indirect=True)
def test_the_log_is_more_exact_than_an_invalid_rule_file(scan, tmp_path):
    results = tmp_path / "out" / "semgrep-child" / "semgrep_pack.json"
    text = json.dumps({"errors": [_error(_INVALID)]})
    assert scan(f"echo 'Error: the disk is full' >&2; echo '{text}' > {results}; exit 7", "whole")[2] == "Error: the disk is full"
