"""A scan that lost a language must say so wherever its result is read."""
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

import raptor
import raptor_agentic
from packages.codeql.agent import CodeQLAgent, CodeQLWorkflowResult
from packages.codeql.database_manager import DatabaseResult
from packages.codeql.language_detector import LanguageInfo
from packages.codeql.query_runner import QueryResult


def _info(lang):
    return LanguageInfo(language=lang, confidence=1.0, file_count=1, extensions_found=set(),
                        build_files_found=[], indicators_found=[])


def _result(tmp_path, outcomes):
    """outcomes: language -> "ok", "no-database", "failed-analysis" or "skipped"."""
    databases, analyses, sarifs = {}, {}, []
    for lang, outcome in outcomes.items():
        if outcome == "skipped":
            continue
        created = outcome != "no-database"
        databases[lang] = DatabaseResult(
            success=created, language=lang, database_path=tmp_path/lang if created else None,
            metadata=None, errors=[] if created else [f"{lang} database refused"],
            duration_seconds=0, cached=False)
        if created:
            sarif = tmp_path/f"codeql_{lang}.sarif"
            sarif.write_text(json.dumps({"version": "2.1.0", "runs": [
                {"tool": {"driver": {"name": f"CodeQL {lang}"}}, "results": []}]}))
            ok = outcome == "ok"
            analyses[lang] = QueryResult(
                success=ok, language=lang, database_path=tmp_path/lang,
                sarif_path=sarif if ok else None, findings_count=0, duration_seconds=0,
                errors=[], suite_name="suite")
            sarifs += [str(sarif)] if ok else []
    return CodeQLWorkflowResult(
        success=any(r.success for r in analyses.values()), repo_path=str(tmp_path),
        timestamp="2026-12-27T00:00:00Z", duration_seconds=0,
        languages_detected={lang: _info(lang) for lang in outcomes},
        databases_created=databases, analyses_completed=analyses,
        total_findings=0, sarif_files=sarifs, errors=[])


@pytest.mark.parametrize("outcomes,status,lost,state", [
    ({"python": "ok", "java": "ok"}, "ok", [], "completed"),
    ({"python": "ok", "java": "no-database"}, "partial", ["java"], "partial"),
    ({"python": "ok", "java": "failed-analysis"}, "partial", ["java"], "partial"),
    ({"python": "ok", "cpp": "skipped"}, "partial", ["cpp"], "partial"),
    ({"python": "failed-analysis", "java": "no-database"}, "error", ["java", "python"], "partial"),
])
def test_summary_and_report(tmp_path, monkeypatch, capsys, outcomes, status, lost, state):
    result = _result(tmp_path, outcomes)
    agent = object.__new__(CodeQLAgent)
    agent.repo_path, agent.out_dir = tmp_path, tmp_path/"out"
    agent.out_dir.mkdir()
    monkeypatch.setattr(agent, "_run_autonomous_analysis", lambda **kwargs: result)
    agent.run_autonomous_analysis()
    agent.print_summary(result)
    shown = capsys.readouterr().out
    assert f"Outcome: {state}" in shown
    assert all(lang in shown for lang in lost)
    assert (result.execution_status, result.lost_languages) == (status, lost)
    agent._save_report(result)
    report = json.loads((agent.out_dir/"codeql_report.json").read_text())
    assert (report["execution_status"], report["lost_languages"]) == (status, lost)
    # The plain summary, printed when reporting is unavailable.
    agent._reporting_result = None
    agent.query_runner = SimpleNamespace(get_sarif_summary=lambda *a, **k: {})
    agent.print_summary(result)
    shown = capsys.readouterr().out
    assert {"ok": "SUCCESS", "partial": "PARTIAL", "error": "FAILED"}[status] in shown
    assert ("No results for: " + ", ".join(lost) in shown) is bool(lost)


def test_agentic_reports_the_lost_language(capsys):
    metrics = {"execution_status": "partial", "lost_languages": ["java"],
               "languages_detected": {"python": {}, "java": {}}, "total_findings": 2}
    phase = raptor_agentic._codeql_phase(True, metrics)
    assert phase["codeql"]["execution_status"] == "partial"
    assert (phase["codeql"]["lost_languages"], phase["codeql"]["findings"]) == (["java"], 2)
    assert phase["error"] == "CodeQL has no results for: java"
    raptor_agentic._print_codeql_outcome(metrics, "")
    shown = capsys.readouterr()
    assert "no results for: java" in shown.err
    assert "complete" not in shown.out

    metrics["execution_status"], metrics["lost_languages"] = "ok", []
    assert "error" not in raptor_agentic._codeql_phase(True, metrics)
    raptor_agentic._print_codeql_outcome(metrics, "")
    assert "scan complete" in capsys.readouterr().out
    assert "error" not in raptor_agentic._codeql_phase(False, None)


@pytest.mark.parametrize("status,lost,code,run_status", [
    ("ok", [], 0, "completed"), ("partial", ["java"], 0, "completed"), ("error", ["java"], 1, "failed"),
])
def test_codeql_run_lifecycle(tmp_path, monkeypatch, status, lost, code, run_status):
    """A partial run completes, says so in its marker, and is ingested."""
    target, out = tmp_path/"target", tmp_path/"run"
    target.mkdir()

    def child(script, args, **_):
        (out/"codeql_python.sarif").write_text(json.dumps({"version": "2.1.0", "runs": []}))
        (out/"codeql_report.json").write_text(json.dumps(
            {"execution_status": status, "lost_languages": lost}))
        return code

    ingested = []
    monkeypatch.setattr(raptor, "_run_script", child)
    monkeypatch.setattr("core.run.output._resolve_active_project", lambda: None)
    monkeypatch.setattr("core.understand_graph.ingest_codeql_sarif",
                        lambda run, repo: ingested.append(Path(run)))
    assert raptor._run_with_lifecycle(
        "codeql", Path("unused.py"), ["--repo", str(target), "--out", str(out)], "CodeQL") == code
    marker = json.loads((out/".raptor-run.json").read_text())
    assert marker["status"] == run_status
    assert ingested == ([out] if code == 0 else [])
    extra = marker.get("extra") or {}
    if status == "partial":
        assert (extra["execution_status"], extra["lost_languages"]) == ("partial", ["java"])
    else:
        assert "execution_status" not in extra
