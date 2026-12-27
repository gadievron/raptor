"""A scan that lost a language must say so wherever its result is read."""
import json
from types import SimpleNamespace

import pytest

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


@pytest.mark.parametrize("outcomes,status,lost,code,state", [
    ({"python": "ok", "java": "ok"}, "ok", [], 0, "completed"),
    ({"python": "ok", "java": "no-database"}, "partial", ["java"], 1, "partial"),
    ({"python": "ok", "java": "failed-analysis"}, "partial", ["java"], 1, "partial"),
    ({"python": "ok", "cpp": "skipped"}, "partial", ["cpp"], 1, "partial"),
    ({"python": "failed-analysis", "java": "no-database"}, "error", ["java", "python"], 1, "partial"),
])
def test_summary_report_and_exit_code(tmp_path, monkeypatch, capsys, outcomes, status, lost, code, state):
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
    assert (result.execution_status, result.lost_languages, result.exit_code) == (status, lost, code)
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


def test_agentic_accepts_only_a_fresh_partial_report(tmp_path):
    report = tmp_path/"codeql_report.json"
    assert not raptor_agentic._is_partial_codeql_report(report, None)
    report.write_text(json.dumps({"execution_status": "partial", "lost_languages": ["java"]}))
    before = raptor_agentic._file_stamp(report)
    assert raptor_agentic._is_partial_codeql_report(report, None)
    assert not raptor_agentic._is_partial_codeql_report(report, before), "left by an earlier run"
    for other in ({"execution_status": "error"}, {}, []):
        report.write_text(json.dumps(other))
        assert not raptor_agentic._is_partial_codeql_report(report, None)
