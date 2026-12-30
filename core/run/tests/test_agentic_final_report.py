"""The closing summary of /agentic states only what was really done."""

import json
import sys
from types import SimpleNamespace

import pytest

from core.orchestration.joern_scan import JoernScanOutcome
from core.run.tests.test_agentic_entrypoint_hardening import _import_agentic

_COUNTS = {"deps_analysed": 3, "vuln_findings": 2, "hygiene_findings": 1,
           "supply_chain_findings": 0}


def test_missed_joern_start_is_stated_at_the_end(capsys):
    """Joern may fail to start on a busy host; the run goes on without it."""
    module = _import_agentic()
    message = "joern scan phase failed: Joern server failed to start within 120s"
    metrics = JoernScanOutcome(errors=[message], degraded=True).metrics()
    assert module._joern_phase(metrics) == {
        "enabled": True, "completed": False, "findings": 0, "errors": [message]}
    module._print_joern_tick(metrics)
    assert "\u26a0 Joern scan incomplete" in capsys.readouterr().out


def test_joern_success_and_absence(capsys):
    module = _import_agentic()
    module._print_joern_tick(JoernScanOutcome().metrics())
    assert capsys.readouterr().out.strip() == "\u2713 Scanned with Joern"
    module._print_joern_tick({})
    assert capsys.readouterr().out == ""
    assert module._joern_phase({})["enabled"] is False


def test_default_sca_run_is_reported():
    """Only the deep phase was counted, so an ordinary run read as disabled."""
    assert _import_agentic()._sca_phase(True, _COUNTS, None) == {
        "enabled": True, "completed": True, **_COUNTS, "llm_reviews": 0, "triage_run": False}


def test_deep_sca_result_wins():
    deep = SimpleNamespace(**{**_COUNTS, "deps_analysed": 9}, llm_reviews_run=4, triage_run=True)
    phase = _import_agentic()._sca_phase(True, _COUNTS, deep)
    assert (phase["deps_analysed"], phase["llm_reviews"], phase["triage_run"]) == (9, 4, True)


@pytest.mark.parametrize("ran", [True, False])
def test_sca_without_a_result_is_not_completed(ran):
    phase = _import_agentic()._sca_phase(ran, {}, None)
    assert (phase["enabled"], phase["completed"], phase["deps_analysed"]) == (ran, False, 0)


@pytest.mark.parametrize(("analysis", "orchestration", "line"), [
    ({"processed": 3, "analyzed": 3}, None, "\u2713 Analysed vulnerabilities"),
    ({"processed": 3, "analyzed": 0},
     {"orchestration": {"findings_analysed": 2}}, "\u2713 Analysed vulnerabilities"),
    ({"processed": 0, "analyzed": 0}, None, "\u2713 No findings to analyse"),
    # The envelope probe refused the model: findings were prepared, none analysed.
    ({"processed": 3, "analyzed": 0}, None, "\u26a0 Vulnerabilities were not analysed"),
    ({"processed": 3, "analyzed": 0},
     {"orchestration": {"findings_analysed": 0}}, "\u26a0 Vulnerabilities were not analysed"),
    ({}, None, "\u26a0 Vulnerabilities were not analysed"),
    # The agent counts what a mechanical check settled as analysed, too.
    ({"processed": 3, "analyzed": 2, "reachability_suppression": {"skipped_llm_calls": 1},
      "fail_open_channel": {"skipped_llm_calls": 1}}, None, "\u26a0 Vulnerabilities were not analysed"),
    ({"processed": 2, "analyzed": 2, "guard_dominance": {"skipped_llm_calls": 2}}, None,
     "\u2713 Settled all findings by mechanical checks"),
    ({"processed": 2, "analyzed": 2, "guard_dominance": {"skipped_llm_calls": 1}}, None,
     "\u2713 Analysed vulnerabilities"),
])
def test_tick_needs_an_analysed_finding(analysis, orchestration, line):
    assert _import_agentic()._analysis_tick(analysis, orchestration).strip().startswith(line)


def test_only_the_report_of_the_completed_phase_is_named(tmp_path):
    """--out may be reused, and a failed phase may leave its report behind."""
    report = _import_agentic()._sca_report
    for name in ("sca", "sca_deep"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "report.md").write_text("old")
    assert report(tmp_path, {}, None) is None
    assert report(tmp_path, _COUNTS, None) == str(tmp_path / "sca" / "report.md")
    assert report(tmp_path, {}, object()) == str(tmp_path / "sca_deep" / "report.md")
    (tmp_path / "sca" / "report.md").unlink()
    assert report(tmp_path, _COUNTS, None) is None


def _whole_run(tmp_path, monkeypatch, capsys, analysed, *options, refusal=None):
    """(closing list, report, output folder) of the real main(), with imported
    findings and a stand-in for the models."""
    module = _import_agentic()
    target, out = tmp_path / "target", tmp_path / "run"
    (target / ".git").mkdir(parents=True)
    (target / "app.py").write_text("print(1)\n")
    (out / "sca").mkdir(parents=True)
    (out / "sca" / "report.md").write_text("left by an earlier run")
    sarif = tmp_path / "found.sarif"
    sarif.write_text(json.dumps({"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "t", "rules": [{"id": "r"}]}},
        "results": [{"ruleId": "r", "message": {"text": "m"}, "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": "app.py"}, "region": {"startLine": 1}}}]}]}]}))

    def agent(*_args, **_options):
        (out / "autonomous" / "autonomous_analysis_report.json").write_text(json.dumps(
            {"mode": "prep_only", "processed": 1, "analyzed": 0, "results": []}))
        return 0, "", ""

    row = {"finding_id": "SARIF-0000", "file_path": "app.py"}
    row.update({"is_true_positive": True, "is_exploitable": False} if analysed
               else {"error": "no answer", "error_type": "blocked"})
    monkeypatch.setattr("packages.llm_analysis.detect_llm_availability", lambda: SimpleNamespace(
        external_llm=True, claude_code=False, llm_available=True))
    def orchestrate(**given):
        if refusal:  # no analysis could start
            given["refusal"].append(refusal)
            return None
        return {"results": [row],
                "orchestration": {"mode": "external_llm", "analysis_model": "stand-in",
                                  "findings_analysed": analysed, "findings_failed": 1 - analysed}}

    monkeypatch.setattr("packages.llm_analysis.orchestrator.orchestrate", orchestrate)
    monkeypatch.setattr("core.run.output._resolve_active_project", lambda: None)
    monkeypatch.setattr(module, "run_command_streaming", agent)
    monkeypatch.setattr(sys, "argv", ["raptor_agentic.py", "--repo", str(target), "--out", str(out),
                                      "--sarif", str(sarif), *options])
    module.main()
    closing = capsys.readouterr().out.split("RAPTOR has autonomously:")[1].split("Review the")[0]
    return closing, json.loads((out / "raptor_agentic_report.json").read_text()), out


@pytest.mark.parametrize("analysed", [0, 1])
def test_closing_list_of_a_whole_run(tmp_path, monkeypatch, capsys, analysed):
    monkeypatch.setattr("packages.sca.agent._find_sca_agent", lambda: None)
    closing, report, _ = _whole_run(tmp_path, monkeypatch, capsys, analysed, "--no-joern-scan")
    assert ("\u2713 Analysed vulnerabilities" in closing) == bool(analysed), closing
    assert ("finding via stand-in" in closing) == bool(analysed), closing
    assert "findings via" not in closing
    assert (report["tools_used"]["sca"], report["phases"]["sca"]["completed"],
            report["outputs"]["sca_report"]) == (False, False, None)


@pytest.mark.parametrize("deep", [False, True], ids=["default agent", "deep phase"])
def test_closing_list_names_the_sca_and_joern_phases(tmp_path, monkeypatch, capsys, deep):
    from core.orchestration import joern_scan

    counts = {**_COUNTS, "deps_analysed": 7}
    agent = tmp_path / "agent.py"
    agent.write_text("")
    monkeypatch.setattr("packages.sca.agent._find_sca_agent", lambda: None if deep else agent)
    monkeypatch.setattr("packages.sca.agent.run_sca_subprocess",
                        lambda *_args, **_options: (0, json.dumps(counts), ""))

    def run_sca(*, output_dir, **_options):
        (output_dir / "report.md").write_text("deep")
        return SimpleNamespace(**counts, llm_reviews_run=0, triage_run=False,
                               findings_path=output_dir / "findings.json")

    monkeypatch.setattr("packages.sca.pipeline.run_sca", run_sca)
    monkeypatch.setattr(joern_scan, "joern_scan_decision",
                        lambda **_: joern_scan.JoernScanDecision(run=True, reason="test"))
    monkeypatch.setattr(joern_scan, "run_joern_scan_phase", lambda *_args, **_options: (
        joern_scan.JoernScanOutcome(degraded=True, errors=["no start"])))
    closing, report, out = _whole_run(
        tmp_path, monkeypatch, capsys, 1, *(["--sca"] if deep else []))

    assert "\u2713 Analysed 7 dependencies (SCA)" in closing
    assert "\u26a0 Joern scan incomplete" in closing
    assert report["tools_used"]["sca"] is True
    assert (report["phases"]["sca"]["enabled"], report["phases"]["sca"]["completed"]) == (True, True)
    assert report["outputs"]["sca_report"] == str(out / ("sca_deep" if deep else "sca") / "report.md")


def test_findings_nobody_analysed_stay_in_every_output(tmp_path, monkeypatch, capsys):
    from core.reporting.outcome import Gap

    monkeypatch.setattr("packages.sca.agent._find_sca_agent", lambda: None)
    record = {}
    monkeypatch.setattr("core.run.complete_run", lambda _out, extra=None, **_: record.update(extra))

    closing, report, out = _whole_run(
        tmp_path, monkeypatch, capsys, 0, "--no-joern-scan",
        refusal=Gap("no usable model is set up.", "Set an API key."))

    assert "Vulnerabilities were not analysed" in closing
    assert report["outcome"]["state"] == "partial"
    assert report["outcome"]["counts"] == {
        "total": 1, "analysed": 0, "settled": 0, "failed": 0, "not_analysed": 1}
    assert [row["status"] for row in report["findings"]] == ["Not analysed"]
    assert report["phases"]["autonomous_analysis"]["completed"] is False
    markdown = (out / "agentic-report.md").read_text()
    assert markdown.index("no usable model is set up. Set an API key.") < markdown.index("## Summary")
    assert "| Not analysed |" in markdown
    summary = (out / "summary.md").read_text()
    assert "Captured findings: 1; Not analysed: 1" in summary
    assert summary.index("Set an API key.") < summary.index("Target:")
    assert (record["findings_count"], record["not_analysed_count"], record["execution_status"]) == (1, 1, "partial")
    assert "no usable model" in record["missing_coverage"]


_SCANNERS = {
    "crash": "import sys; print('MemoryError: no room', file=sys.stderr); sys.exit(1)",
    "no pack": "raise SystemExit(4)",
    "slow": "import time; time.sleep(60)",
}


@pytest.mark.parametrize(("fault", "said", "marker"), [
    ("crash", "broke off with exit code 1 (MemoryError: no room)", "semgrep_failed"),
    ("no pack", "no rule pack gave a usable result", "semgrep_failed"),
    ("slow", "was stopped after 3 s (--phase-timeout)", "semgrep_timeout"),
])
def test_a_lost_semgrep_scan_is_named_when_codeql_goes_on(tmp_path, monkeypatch, capsys, fault, said, marker):
    """Only the two scanner programs are replaced; /agentic starts and reads them itself."""
    import subprocess

    module = _import_agentic()
    target, out = tmp_path / "target", tmp_path / "run"
    (target / ".git").mkdir(parents=True)
    (target / "app.py").write_text("print(1)\n")
    codeql = ("import json, pathlib, sys; d = pathlib.Path(sys.argv[1]); d.mkdir(parents=True, exist_ok=True); "
              "(d / 'c.sarif').write_text(json.dumps({'version': '2.1.0', 'runs': []})); "
              "(d / 'codeql_report.json').write_text(json.dumps({'execution_status': 'ok', "
              "'languages_detected': {'python': 1}, 'sarif_files': [str(d / 'c.sarif')], 'total_findings': 0}))")
    real, record = subprocess.Popen, {}

    def popen(command, *args, **options):
        if isinstance(command, list) and any("static-analysis/scanner.py" in str(part) for part in command):
            command = [sys.executable, "-c", _SCANNERS[fault]]
        elif isinstance(command, list) and any("codeql/agent.py" in str(part) for part in command):
            command = [sys.executable, "-c", codeql, str(out / "codeql")]
        return real(command, *args, **options)

    monkeypatch.setattr(module.subprocess, "Popen", popen)
    monkeypatch.setattr("packages.sca.agent._find_sca_agent", lambda: None)
    monkeypatch.setattr("packages.llm_analysis.detect_llm_availability", lambda: SimpleNamespace(
        external_llm=False, claude_code=False, llm_available=False))
    monkeypatch.setattr("core.run.output._resolve_active_project", lambda: None)
    monkeypatch.setattr("core.run.complete_run", lambda _out, extra=None, **_: record.update(extra))
    monkeypatch.setattr(sys, "argv", ["raptor_agentic.py", "--repo", str(target), "--out", str(out),
                                      "--codeql", "--no-joern-scan", "--phase-timeout", "3"])
    module.main()

    console = capsys.readouterr().out
    assert "NOT COMPLETE" in console
    assert said in console.split("RAPTOR has autonomously:")[1]
    assert "Scanned with Semgrep" not in console
    assert said in (out / "agentic-report.md").read_text().split("## Summary")[0]
    assert said in json.loads((out / "raptor_agentic_report.json").read_text())["phases"]["scanning"]["error"]
    assert record["execution_status"] == "partial"
    assert said in record["missing_coverage"]
    assert marker in record
