"""A finding whose analysis fails reads as not analysed, never as not exploitable."""

import json
from pathlib import Path
import subprocess
import sys
import threading
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

import raptor_codeql
from core.audit.tests.test_interrupted_audit_continues import _Answer, _Model
from core.llm import detection
from core.sandbox import SandboxSetupError
from packages.autonomous.exploit_validator import ValidationResult
from packages.codeql.autonomous_analyzer import (
    AutonomousAnalysisResult, AutonomousCodeQLAnalyzer, VulnerabilityAnalysis,
)
from packages.codeql.tests.test_finding_selection import _result, _run, _write, workflow  # noqa: F401 — fixture

REPO = Path(__file__).resolve().parents[3]
_real_get_llm_client = raptor_codeql.get_llm_client


def _judged(exploitable, error=None):
    return AutonomousAnalysisResult(
        finding=None, dataflow_validation=None, exploitable=bool(exploitable), exploit_code=None,
        exploit_compiled=False, validation_result=None, refinement_iterations=0, total_duration_seconds=0,
        analysis=VulnerabilityAnalysis(
            is_true_positive=True, is_exploitable=exploitable, exploitability_score=0.5,
            severity_assessment="high", reasoning="", attack_scenario="", prerequisites=[], impact="",
            cvss_estimate=5, mitigation="", error=error))


def _paths(tmp_path):
    return [_write(tmp_path, "all.sarif", _run(
        _result("first", "error"), _result("second", "warning"), _result("third", "note")))]


@pytest.fixture
def no_stored_answer(monkeypatch):
    """Forget whether another test found a model. The answer is kept per process."""
    monkeypatch.setattr(detection, "_cached_llm_availability", None)


@pytest.fixture
def said(monkeypatch):
    lines = []
    for level in ("info", "warning", "error"):
        monkeypatch.setattr(raptor_codeql.logger, level, lambda text, *args, **_kw: lines.append(text % args))
    return lines


@pytest.mark.parametrize("failure", [
    _judged(False, error="service down"), _judged(False, error=""), RuntimeError("service down"), RuntimeError()])
def test_a_failed_analysis_is_no_verdict(tmp_path, workflow, said, capsys, failure):  # noqa: F811
    start, analyze, _client = workflow
    analyze.side_effect = [_judged(True), failure, _judged(False)]
    summary = start(_paths(tmp_path), 3)  # Two of three have a verdict: partial, not failed.
    assert (summary["analyzed"], summary["exploitable"]) == (2, 1)
    assert summary["analysis_selection"]["failed"] == 1
    entry, = summary["not_analysed"]
    assert (entry["rule_id"], entry["file"]) == ("second", "src/second.py")
    assert entry["reason"] in ("service down", "unknown error", "RuntimeError")
    assert "1 of 3 selected findings" in summary["missing_analysis"]
    assert said.count("✗ Not exploitable") == 1
    assert f"⊘ Not analysed: {entry['reason']}" in said
    screen = capsys.readouterr().out
    assert "Not analysed: 1 " in screen and entry["reason"] in screen


def test_a_run_without_a_single_verdict_fails(tmp_path, workflow, said):  # noqa: F811
    start, analyze, _client = workflow
    analyze.side_effect = [_judged(False, error="service down"), RuntimeError("service down")]
    summary = start(_paths(tmp_path), 2, status=1)
    assert summary["analyzed"] == 0 and len(summary["not_analysed"]) == 2
    assert "✗ Not exploitable" not in said


def test_without_a_model_no_finding_has_a_verdict(tmp_path, workflow, said, capsys):  # noqa: F811
    start, analyze, client = workflow
    client.return_value = None
    summary = start(_paths(tmp_path), 2, status=1)
    analyze.assert_not_called()
    assert [entry["rule_id"] for entry in summary["not_analysed"]] == ["first", "second"]
    assert summary["analyzed"] == 0 and "✗ Not exploitable" not in said
    assert "models.json" in summary["missing_analysis"] and "models.json" in capsys.readouterr().out


@pytest.mark.usefixtures("no_stored_answer")
@pytest.mark.parametrize("text, reason", [
    ('{"models": [', "It is not valid JSON: line 1"), ('{"models": {}}', '"models" is not a list.')])
def test_a_models_file_that_cannot_be_used_is_the_reason(
        tmp_path, workflow, said, capsys, monkeypatch, text, reason):  # noqa: F811
    start, analyze, client = workflow
    settings = tmp_path / "models.json"
    settings.write_text(text)
    settings.chmod(0o600)
    monkeypatch.setenv("RAPTOR_CONFIG", str(settings))
    monkeypatch.setenv("OPENAI_API_KEY", "dummy")
    client.side_effect = _real_get_llm_client
    summary = start(_paths(tmp_path), 3, status=1)
    analyze.assert_not_called()
    screen = capsys.readouterr().out
    assert len(summary["not_analysed"]) == 3
    assert all(reason in entry["reason"] and str(settings) in entry["reason"] for entry in summary["not_analysed"])
    assert screen.count(reason) == 1 and "API key" not in screen + summary["missing_analysis"]


@pytest.mark.usefixtures("no_stored_answer")
def test_an_unexpected_error_comes_with_advice(tmp_path, workflow, said, monkeypatch):  # noqa: F811
    start, _analyze, client = workflow
    settings = tmp_path / "models.json"
    settings.write_text('{"models": [{"provider": "openai", "model": 5, "api_key": "dummy"}]}')
    settings.chmod(0o600)
    monkeypatch.setenv("RAPTOR_CONFIG", str(settings))
    monkeypatch.setenv("OPENAI_API_KEY", "dummy")
    client.side_effect = _real_get_llm_client
    reason = start(_paths(tmp_path), 1, status=1)["not_analysed"][0]["reason"]
    assert reason.startswith("The language model could not be set up: ") and reason.endswith(". Check models.json.")


def test_a_proxy_that_cannot_start_does_not_blame_models_json():
    from core.llm.egress import LLMEgressBringupError
    assert raptor_codeql._why_no_model([LLMEgressBringupError("no proxy")]) == "no proxy"


def test_different_reasons_stand_with_their_findings(tmp_path, workflow, said, capsys):  # noqa: F811
    start, analyze, _client = workflow
    analyze.side_effect = [RuntimeError("service down"), RuntimeError("answer cut off")]
    start(_paths(tmp_path), 2, status=1)
    screen = capsys.readouterr().out
    assert "src/first.py:0: service down" in screen and "src/second.py:0: answer cut off" in screen


def test_a_sandbox_that_cannot_start_keeps_the_earlier_verdicts(tmp_path, workflow, said):  # noqa: F811
    start, analyze, _client = workflow
    analyze.side_effect = [_judged(True), SandboxSetupError("no isolation")]
    with pytest.raises(SandboxSetupError):
        start(_paths(tmp_path), 3)
    summary = json.loads((tmp_path / "out" / "autonomous_summary.json").read_text())
    assert (summary["analyzed"], summary["exploitable"]) == (1, 1)
    assert [entry["rule_id"] for entry in summary["not_analysed"]] == ["second", "third"]
    assert "✗ Not exploitable" not in said


def test_a_model_that_does_not_decide_gives_no_verdict(tmp_path, workflow, said, capsys):  # noqa: F811
    start, analyze, _client = workflow
    analyze.side_effect = [_judged(None)]
    summary = start(_paths(tmp_path), 1)
    assert (summary["analyzed"], summary["undecided"], summary["exploitable"]) == (1, 1, 0)
    assert summary["not_analysed"] == [] and "✗ Not exploitable" not in said
    assert "Without a verdict from the model: 1" in capsys.readouterr().out


@pytest.mark.parametrize("readable,status", [(True, 0), (False, 1)])
def test_a_result_file_that_cannot_be_read_is_a_gap(tmp_path, workflow, said, capsys, readable, status):  # noqa: F811
    start, _analyze, _client = workflow
    lost = _write(tmp_path, "lost.sarif", _run(_result("lost", "error")))
    paths = [*(_paths(tmp_path) if readable else []), lost]
    monkey = raptor_codeql.select_findings_for_analysis

    def select(files, cap, **options):
        lost.write_text("{")  # Damaged after the scan has counted its findings.
        return monkey(files, cap, **options)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(raptor_codeql, "select_findings_for_analysis", select)
        summary = start(paths, 3, status=status)
    assert "lost.sarif" in summary["missing_analysis"] and "lost.sarif" in capsys.readouterr().out
    assert summary["analyzed"] == (3 if readable else 0)


@pytest.mark.parametrize("step", ["model", "sandbox", "disk"])
def test_a_later_failure_does_not_cost_the_verdict(tmp_path, workflow, said, capsys, monkeypatch, step):  # noqa: F811
    start, analyze, _client = workflow
    validator = Mock()
    validator.check_mitigations.return_value = (True, "")
    if step == "sandbox":
        validator.validate_exploit.side_effect = SandboxSetupError("no isolation")
    validator.validate_exploit.return_value = ValidationResult(step == "disk", ["no"], [])
    repair = Mock()
    repair.refine_exploit_iteratively.side_effect = RuntimeError("budget exceeded")
    analyzer = AutonomousCodeQLAnalyzer(Mock(), validator, repair, enable_visualization=False)
    monkeypatch.setattr(analyzer, "_check_reachability", lambda *_a: None)
    monkeypatch.setattr(analyzer, "analyze_vulnerability", lambda *_a, **_k: _judged(True).analysis)
    monkeypatch.setattr(analyzer, "generate_exploit", lambda *_a: "int main;")
    if step == "disk":
        monkeypatch.setattr("packages.codeql.autonomous_analyzer.save_json", Mock(side_effect=OSError("disk full")))
    analyze.side_effect = analyzer.analyze_finding_autonomous
    if step == "sandbox":
        with pytest.raises(SandboxSetupError):
            start(_paths(tmp_path), 2)
        summary = json.loads((tmp_path / "out" / "autonomous_summary.json").read_text())
        assert (summary["analyzed"], summary["exploitable"], len(summary["not_analysed"])) == (1, 1, 1)
    else:
        summary = start(_paths(tmp_path), 2)
        assert (summary["analyzed"], summary["exploitable"], summary["not_analysed"]) == (2, 2, [])
    screen = capsys.readouterr().out
    if step == "disk":
        assert (summary["exploits_generated"], summary["exploits_compiled"]) == (0, 0)
        assert "Not saved: 2 generated exploits. Reason: disk full." in summary["missing_analysis"]
        assert "Not saved: 2" in screen and "Exploits generated: 0" in screen and "Exploits: autonomous/" not in screen
    else:
        assert summary["exploits_generated"] == summary["exploitable"]
        assert step == "sandbox" or "Exploits: autonomous/" in screen


def test_names_and_reasons_are_cleaned():
    candidate = SimpleNamespace(run={}, result={"ruleId": "a\x1b[2J", "locations": [{"physicalLocation": {
        "artifactLocation": {"uri": "b\u202e.c"}, "region": {"startLine": "4"}}}]})
    entry = raptor_codeql._not_analysed(candidate, "refused\n\x1b[1m key sk-ant-api03-" + "a" * 40)
    assert "\x1b" not in json.dumps(entry, ensure_ascii=False) and "\u202e" not in entry["file"]
    assert "a" * 40 not in entry["reason"] and entry["line"] == 0


CODEQL = '''#!/usr/bin/python3 -I
import json, os, sys
args = sys.argv[1:]
option = lambda name: next(a.split("=", 1)[1] for a in args if a.startswith(name + "="))
if "version" in args[:1] or "--version" in args:
    print(json.dumps({"productName": "CodeQL", "version": "2.23.0"}) if "json" in " ".join(args)
          else "CodeQL command-line toolchain release 2.23.0.")
elif args[:2] == ["database", "create"]:
    folder, language = next(a for a in args[2:] if a.startswith("/")), option("--language")
    os.makedirs(folder + "/db-" + language, exist_ok=True)
    with open(folder + "/codeql-database.yml", "w") as out:
        out.write(f"primaryLanguage: {language}\\nfinalised: true\\nbaselineLinesOfCode: 5\\n")
elif args[:2] == ["database", "analyze"]:
    result = {"ruleId": "cpp/overflow", "level": "error", "message": {"text": "copy without a limit"},
              "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.c"}, "region": {"startLine": 4}}}]}
    with open(option("--output"), "w") as out:
        json.dump({"version": "2.1.0", "runs": [{"tool": {"driver": {
            "name": "CodeQL", "rules": [{"id": "cpp/overflow"}]}}, "results": [result]}]}, out)
elif args[:1] == ["resolve"]:
    print("[]" if args[1:2] == ["queries"] else "{}")
'''


class _Refuses(_Answer):
    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        self.send_error(400, "this model is switched off")


@pytest.fixture
def codeql(tmp_path):
    """Run ``raptor.py codeql --analyze`` with stand-ins for CodeQL and the model."""
    model = _Model()
    model.hold = False
    threading.Thread(target=model.serve_forever, daemon=True).start()
    tmp_path.chmod(0o755)
    for name in ("home", "data", "config", "tmp", "bin", "target"):
        (tmp_path / name).mkdir(mode=0o700)
    (tmp_path / "bin" / "codeql").write_text(CODEQL)
    (tmp_path / "bin" / "codeql").chmod(0o700)
    (tmp_path / "target" / "a.c").write_text(
        "#include <string.h>\nint f(char *s) {\n  char b[8];\n  strcpy(b, s);\n  return b[0];\n}\n")

    def run(name="gpt-5.2", text=None):
        settings = tmp_path / "config" / "models.json"
        settings.write_text(text or json.dumps({"models": [{
            "provider": "openai", "model": name, "api_key": "dummy",
            "api_base": f"http://127.0.0.1:{model.server_port}/v1"}]}))
        settings.chmod(0o600)
        env = {
            "PATH": f"{Path(sys.executable).parent}:/usr/bin:/bin", "LANG": "C.UTF-8",
            "HOME": str(tmp_path / "home"), "XDG_DATA_HOME": str(tmp_path / "data"),
            "TMPDIR": str(tmp_path / "tmp"), "RAPTOR_DIR": str(REPO), "_RAPTOR_TRUSTED": "1",
            "RAPTOR_CONFIG": str(settings), "RAPTOR_CC_TRANSPORT_DISABLED": "1",
            "OLLAMA_HOST": "http://127.0.0.1:9", "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONPATH": ":".join(path for path in sys.path if path),
        }
        done = subprocess.run(
            [sys.executable, str(REPO / "raptor.py"), "codeql", "--repo", str(tmp_path / "target"),
             "--out", str(tmp_path / "out"), "--languages", "cpp", "--analyze",
             "--codeql-cli", str(tmp_path / "bin" / "codeql")],
            cwd=REPO, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=110)
        log = done.stdout + done.stderr
        path = tmp_path / "out" / "autonomous_summary.json"
        assert path.is_file(), log[-3000:]
        return done.returncode, log, json.loads(path.read_text())

    yield SimpleNamespace(run=run, model=model, out=tmp_path / "out")
    model.shutdown()
    model.server_close()


@pytest.mark.slow
@pytest.mark.wall_budget(120.0)
@pytest.mark.skipif(sys.platform != "linux", reason="Linux launch protection")
def test_the_command_says_so_when_the_model_refuses(codeql):
    codeql.model.RequestHandlerClass = _Refuses
    status, log, summary = codeql.run()
    assert status == 1, log[-3000:]
    assert summary["analyzed"] == 0 and summary["not_analysed"][0]["file"] == "a.c"
    assert "Not analysed: 1 of 1 selected findings" in log
    assert "Not exploitable" not in log, log[-3000:]
    run = json.loads((codeql.out / ".raptor-run.json").read_text())
    assert (run["status"], run["extra"]["execution_status"]) == ("completed", "partial")
    assert "Not analysed" in run["extra"]["missing_coverage"]


@pytest.mark.slow
@pytest.mark.wall_budget(120.0)
@pytest.mark.skipif(sys.platform != "linux", reason="Linux launch protection")
def test_the_command_names_a_broken_models_file(codeql):
    status, log, summary = codeql.run(text='{"models": [\n')
    assert status == 1, log[-3000:]
    assert "It is not valid JSON: line 2" in summary["not_analysed"][0]["reason"]
    assert "No language model is available" not in log and "Traceback" not in log, log[-3000:]


@pytest.mark.slow
@pytest.mark.wall_budget(120.0)
@pytest.mark.skipif(sys.platform != "linux", reason="Linux launch protection")
def test_the_command_saves_the_exploit_the_model_wrote(codeql):
    status, log, summary = codeql.run()
    assert status == 0, log[-3000:]
    assert (summary["exploitable"], summary["exploits_generated"], summary["not_analysed"]) == (1, 1, [])
    exploit, = (codeql.out / "autonomous").glob("*_exploit.c")
    assert exploit.read_text() == "Nothing more to add."
