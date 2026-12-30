"""Where a rule ran out of time, no match proves nothing and a match still counts."""
import json

import pytest

from core.audit import sweep
from core.audit.sweep_memo import SweepMemo
from core.testing.module_bindings import patch_module_attribute
from packages.checker_synthesis import replay_sweep, synthesise
from packages.checker_synthesis.models import SeedBug, SynthesisedRule
from packages.hypothesis_validation.adapters import semgrep as adapter_module
from packages.llm_analysis import patch_gate
from packages.semgrep import runner
from packages.semgrep.models import SemgrepFinding, SemgrepResult, parse_json_output

_FUNCTION, _RULE = "function", "rule"


def _output(file, limit):
    """What Semgrep 1.177.0 writes for the time limit of one function, and of one rule."""
    path = str(file)
    data = {"version": "1.177.0", "paths": {"scanned": [path]}, "errors": []}
    if limit == _FUNCTION:
        data["time"] = {"fixpoint_timeouts": [{
            "error_type": "Fixpoint timeout", "severity": "warn",
            "message": f"Fixpoint timeout while performing taint analysis at {path}:1:0 [rules: 1, first: a.command]",
            "location": {"path": path, "start": {"line": 1, "col": 1, "offset": 0}}}]}
    elif limit == _RULE:
        data["errors"] = [{"code": 2, "level": "warn", "type": "Timeout", "rule_id": "a.command", "path": path,
                           "message": f"Timeout when running a.command on {path}:\n "}]
    return data


def _result(file, limit, lines=()):
    parsed = parse_json_output(json.dumps(_output(file, limit)))
    return SemgrepResult(
        findings=[SemgrepFinding(file=str(file), line=line, rule_id="a.command", message="m") for line in lines],
        files_examined=parsed["files_examined"], files_failed=parsed["files_failed"],
        cut_short=parsed["cut_short"], errors=parsed["errors"])


@pytest.fixture
def scanned(tmp_path, monkeypatch):
    """A file, and a way to say what a scan of it gives."""
    file = tmp_path / "big.py"
    file.write_text("x = 1\n" * 30, encoding="utf-8")

    def gives(limit, lines=()):
        result = _result(file, limit, lines)
        assert result.ok
        monkeypatch.setattr(runner, "is_available", lambda: True)
        monkeypatch.setattr(runner, "run_rule", lambda *args, **kwargs: result)
        monkeypatch.setattr(replay_sweep.semgrep_runner, "run_rule", lambda *args, **kwargs: result)
        patch_module_attribute(monkeypatch, adapter_module, "semgrep_pkg", "run_rule", lambda **kwargs: result)
        return file
    return gives


@pytest.mark.parametrize("limit", [_FUNCTION, _RULE])
def test_the_reader_names_file_and_rule(tmp_path, limit):
    result = _result(tmp_path / "big.py", limit)
    [row] = result.cut_short
    assert result.files_failed == [row] and row["path"].endswith("big.py") and "a.command" in row["reason"]
    assert _result(tmp_path / "big.py", None).cut_short == []


@pytest.mark.parametrize(("limit", "lines", "outcome"), [
    (None, (), "refuted"), (_FUNCTION, (), "inconclusive"), (_RULE, (), "inconclusive"),
    (_FUNCTION, (20,), "inconclusive"), (_FUNCTION, (3,), "confirmed"), (_RULE, (3,), "confirmed")])
def test_audit_does_not_refute_with_a_rule_that_was_cut_short(scanned, limit, lines, outcome):
    file = scanned(limit, lines)
    result = sweep.run_semgrep_sweep(
        target_path=file.parent, file_path=file.name, function_name="f", rule_config="rule.yaml",
        line_start=1, line_end=10)
    assert result.outcome == outcome
    if outcome == "inconclusive":
        assert "a.command" in result.details["reason"]
        assert result.details["substrate"]["tier"] == "rule-coverage"
    memo = SweepMemo()
    memo.put(("key",), result)
    # The next check runs the rule again: with less load it may finish.
    assert (memo.get(("key",)) is None) is (limit is not None)


@pytest.mark.parametrize("limit", [_FUNCTION, _RULE])
def test_a_hypothesis_is_not_judged_by_the_silence_of_such_a_rule(scanned, monkeypatch, limit):
    adapter = adapter_module.SemgrepAdapter(sandbox=False)
    monkeypatch.setattr(adapter, "is_available", lambda: True)
    silent = adapter.run("rules: []", scanned(limit), env={})
    assert not silent.success and "a.command" in silent.error
    found = adapter.run("rules: []", scanned(limit, (3,)), env={})
    assert found.success and len(found.matches) == 1 and "a.command" in found.summary


@pytest.mark.parametrize(("limit", "hits", "detector"), [
    (None, (), "silenced"), (_FUNCTION, (), "error"), (_RULE, (), "error"), (_FUNCTION, (3,), "still-firing")])
def test_a_patch_is_not_called_good_because_the_rule_was_cut_short(tmp_path, monkeypatch, limit, hits, detector):
    (tmp_path / "vuln.py").write_text("a = 1\nb = 2\nc = 3\n", encoding="utf-8")
    checkers = tmp_path / "checkers"
    checkers.mkdir()
    (checkers / "own.yml").write_text("rules: []\n", encoding="utf-8")
    answers = iter([(None, (3,)), (limit, hits)])
    monkeypatch.setattr(patch_gate, "_make_runner", lambda *args: None)
    monkeypatch.setattr(patch_gate, "_compile_annotation", lambda *args: "skipped")
    monkeypatch.setattr(patch_gate, "_import_sandbox_run", lambda: lambda *args: None)
    monkeypatch.setattr(patch_gate, "_git_apply", lambda *args: (True, ""))
    monkeypatch.setattr(runner, "run_rule", lambda target, **kwargs: _result(target, *next(answers)))
    patch = "```diff\n--- a/vuln.py\n+++ b/vuln.py\n@@ -1,3 +1,3 @@\n a = 1\n b = 2\n-c = 3\n+c = 4\n```\n"
    result = patch_gate.run_patch_gate(
        patch, repo_path=tmp_path, file_path="vuln.py", start_line=1, end_line=3, rule_id="own", tool="semgrep",
        checkers_dir=checkers)
    assert result.detector == detector, result.notes
    assert result.reliable is (limit is None or bool(hits))


@pytest.mark.parametrize("lines", [(), (3,)])
def test_a_stored_rule_gets_no_credit_for_a_file_it_did_not_finish(scanned, lines):
    file, report = scanned(_FUNCTION, lines), replay_sweep.SweepReport()
    matches, errored = replay_sweep._sweep_semgrep_rule(
        report, file.parent, file, rule_id="own", cwe="CWE-78", provenance="rule-library", tier="library",
        tp_rate=None, targets_tested=0)
    assert errored and len(matches) == len(lines) and "a.command" in report.errors[0]


@pytest.mark.parametrize(("limit", "passed"), [(None, True), (_FUNCTION, None)])
def test_a_new_rule_does_not_pass_a_control_that_it_did_not_finish(scanned, tmp_path, limit, passed):
    scanned(limit, (20,))  # a match outside the patched lines
    seed = SeedBug(file="big.py", function="f", line_start=1, line_end=3, cwe="CWE-78", reasoning="r")
    rule = SynthesisedRule(engine="semgrep", rule_id="own", body="", fix_patch="x = 2\n")
    verdict, errors = synthesise._fix_mutant_control(seed, rule, tmp_path / "rule.yml", tmp_path, "semgrep")
    assert verdict is passed, errors
