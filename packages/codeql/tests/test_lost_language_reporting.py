"""A scan that lost a language must say so wherever its result is read."""
import json
import subprocess
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

import raptor
import raptor_agentic
from core.reporting.adapters import context_from_sarif, stages_from_phases
from packages.codeql.agent import CodeQLAgent, CodeQLWorkflowResult
from packages.codeql.database_manager import DatabaseResult
from packages.codeql.language_detector import LanguageInfo
from packages.codeql.query_runner import QueryResult


def _info(lang):
    return LanguageInfo(language=lang, confidence=1.0, file_count=1, extensions_found=set(),
                        build_files_found=[], indicators_found=[])


def _result(tmp_path, outcomes, failed_passes=()):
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
        total_findings=0, sarif_files=sarifs, errors=[], failed_passes=list(failed_passes))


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
    stages = []
    def capture(paths, **kwargs):
        stages.extend(kwargs["stages"])
        return context_from_sarif(paths, **kwargs)
    monkeypatch.setattr("core.reporting.adapters.context_from_sarif", capture)
    # A reused output directory: this run replaces the older report.
    (agent.out_dir/"codeql_report.json").write_text('{"execution_status": "ok"}')
    agent.run_autonomous_analysis()
    assert [stage.state for stage in stages] == [
        {"ok": "completed", "partial": "partial", "error": "failed"}[status]]
    agent.print_summary(result)
    shown = capsys.readouterr().out
    assert f"Outcome: {state}" in shown
    assert all(lang in shown for lang in lost)
    assert (result.execution_status, result.lost_languages) == (status, lost)
    report = json.loads((agent.out_dir/"codeql_report.json").read_text())
    assert (report["execution_status"], report["lost_languages"]) == (status, lost)
    # The minimal report, written when the full one cannot be.
    with monkeypatch.context() as broken:
        broken.setattr(CodeQLWorkflowResult, "to_dict", lambda self: {}["unserialisable"])
        agent._save_report(result)
    report = json.loads((agent.out_dir/"codeql_report.json").read_text())
    assert report["schema_version"] == "minimal-fallback"
    assert (report["execution_status"], report["lost_languages"]) == (status, lost)
    assert report["missing_coverage"] == result.missing_coverage
    # The plain summary, printed when reporting is unavailable.
    agent._reporting_result = None
    agent.query_runner = SimpleNamespace(get_sarif_summary=lambda *a, **k: {})
    agent.print_summary(result)
    shown = capsys.readouterr().out
    assert {"ok": "SUCCESS", "partial": "PARTIAL", "error": "FAILED"}[status] in shown
    assert ("No results for: " + ", ".join(lost) in shown) is bool(lost)


def test_agentic_reports_the_lost_language(capsys):
    metrics = {"execution_status": "partial", "missing_coverage": "No results for: java",
               "lost_languages": ["java"],
               "languages_detected": {"python": {}, "java": {}}, "total_findings": 2}
    phase = raptor_agentic._codeql_phase(True, metrics, ran=True)
    assert phase["codeql"]["execution_status"] == "partial"
    assert (phase["codeql"]["lost_languages"], phase["codeql"]["findings"]) == (["java"], 2)
    assert phase["error"] == "CodeQL is incomplete. No results for: java"
    raptor_agentic._print_codeql_outcome(metrics, "")
    shown = capsys.readouterr()
    assert "No results for: java" in shown.err
    assert "complete" not in shown.out

    metrics["execution_status"], metrics["lost_languages"] = "ok", []
    assert "error" not in raptor_agentic._codeql_phase(True, metrics, ran=True)
    raptor_agentic._print_codeql_outcome(metrics, "")
    assert "scan complete" in capsys.readouterr().out


@pytest.mark.parametrize("ran,metrics,state,line", [
    (True, {"execution_status": "ok"}, "completed", "✓ Scanned with CodeQL"),
    (True, {"execution_status": "partial", "missing_coverage": "No results for: java"},
     "partial", "⚠ CodeQL is incomplete. No results for: java"),
    (True, {"execution_status": "error"}, "partial", "⚠ CodeQL did not report success. unknown"),
    (True, {"execution_status": "new-word"}, "partial", "⚠ CodeQL did not report success. unknown"),
    (True, {"total_findings": 3}, "partial", "⚠ CodeQL did not report success. unknown"),
    (True, {}, "partial", "✗ CodeQL failed. It has no results in this scan"),
    (False, {}, "completed", ""),
])
def test_agentic_scan_stage_and_closing_line(capsys, ran, metrics, state, line):
    """Only an ``ok`` CodeQL run leaves the scanning stage completed."""
    scanning = {"completed": True, **raptor_agentic._codeql_phase(True, metrics, ran=ran)}
    [stage] = stages_from_phases({"scanning": scanning}, producer="agentic")
    assert stage.state == state
    raptor_agentic._print_codeql_tick(ran, metrics)
    assert capsys.readouterr().out.strip() == line
    assert stage.reason == (line[2:] if state == "partial" else "")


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
            {"execution_status": status, "missing_coverage": "No results for: java" if lost else ""}))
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
        assert (extra["execution_status"], extra["missing_coverage"]) == ("partial", "No results for: java")
    else:
        assert "execution_status" not in extra


def test_failed_query_pass_is_partial(tmp_path):
    result = _result(tmp_path, {"python": "ok"}, failed_passes=["IRIS (python)"])
    assert (result.success, result.execution_status, result.lost_languages) == (True, "partial", [])
    data = result.to_dict()
    assert data["failed_passes"] == ["IRIS (python)"]
    assert data["missing_coverage"] == "Failed query passes: IRIS (python)"


def test_a_scan_without_the_build_is_told_at_the_end_and_in_the_report(tmp_path):
    """It is no gap: the language was scanned, only in another way than asked for."""
    result = _result(tmp_path, {"cpp": "ok", "python": "ok"})
    result.databases_created["cpp"].without_build = "The cpp build failed"
    data = result.to_dict()
    assert (data["execution_status"], data["without_build"]) == ("ok", ["The cpp build failed."])
    (tmp_path / "codeql_report.json").write_text(json.dumps(data))
    assert raptor._codeql_run_status(tmp_path) == {"left_out": ["The cpp build failed."]}


@pytest.fixture
def background_phases_end(monkeypatch):
    """Wait for the phases that main() started beside the scan. A test that
    leaves main() early must not let them run on into the next test."""
    yield
    for thread in threading.enumerate():
        if thread.name.startswith("phase-"):
            thread.join(120)
            assert not thread.is_alive(), thread.name


@pytest.mark.parametrize("child_exit", [0, 1])
@pytest.mark.usefixtures("background_phases_end")
def test_agentic_main_continues_with_a_partial_codeql_run(tmp_path, monkeypatch, capsys, child_exit):
    """Through the real main(), up to the first phase after collection."""
    class NextPhase(BaseException):
        pass

    def next_phase(**kwargs):
        raise NextPhase(kwargs["codeql_covered_languages"])

    target, codeql = tmp_path/"target", tmp_path/"run"/"codeql"
    target.mkdir()
    codeql.mkdir(parents=True)
    (target/"app.py").write_text("print(1)\n")
    result = _result(codeql, {"python": "ok", "java": "no-database"})
    (tmp_path/"report.json").write_text(json.dumps(result.to_dict()))
    real_popen = subprocess.Popen

    def popen(cmd, *args, **kwargs):
        if any(str(part).endswith("packages/codeql/agent.py") for part in cmd):
            cmd = [sys.executable, "-c",
                   "import shutil, sys; shutil.copy(sys.argv[1], sys.argv[2]); "
                   f"print('java database refused', file=sys.stderr); sys.exit({child_exit})",
                   str(tmp_path/"report.json"), str(codeql/"codeql_report.json")]
        return real_popen(cmd, *args, **kwargs)

    monkeypatch.setattr(raptor_agentic.subprocess, "Popen", popen)
    monkeypatch.setattr("core.orchestration.joern_scan.joern_scan_decision", next_phase)
    monkeypatch.setattr("core.git.snapshot.commit_snapshot",
                        lambda *args, **kwargs: SimpleNamespace(returncode=0))
    monkeypatch.setattr("packages.sca.agent._find_sca_agent", lambda: None)
    monkeypatch.setattr(sys, "argv", ["raptor_agentic.py", "--repo", str(target), "--codeql-only",
                                      "--languages", "python,java", "--out", str(tmp_path/"run")])
    if child_exit:
        with pytest.raises(SystemExit) as stopped:
            raptor_agentic.main()
        assert stopped.value.code == 1
        return
    with pytest.raises(NextPhase) as reached:
        raptor_agentic.main()
    assert reached.value.args == (frozenset({"python"}),)
    [main] = [entry for entry in reached.traceback if entry.name == "main"]
    assert main.locals["all_sarif_files"] == [codeql/"codeql_python.sarif"]
    shown = capsys.readouterr()
    assert "CodeQL is incomplete. No results for: java" in shown.err
    assert "SARIF files: 1" in shown.out


def test_files_the_build_did_not_compile_again_make_the_result_partial(tmp_path):
    result = _result(tmp_path, {"cpp": "ok"})
    result.databases_created["cpp"].not_compiled = ["a.c", "b.c"]
    data = result.to_dict()
    assert (result.success, data["execution_status"]) == (True, "partial")
    assert data["missing_coverage"].startswith("2 cpp source files were not read. The build seems to have compiled them earlier.")
    assert data["databases_created"]["cpp"]["not_compiled"] == ["a.c", "b.c"]


def test_a_build_that_could_not_be_checked_makes_the_result_partial(tmp_path):
    result = _result(tmp_path, {"cpp": "ok"})
    result.databases_created["cpp"].build_unchecked = True
    data = result.to_dict()
    assert (result.success, data["execution_status"]) == (True, "partial")
    assert data["missing_coverage"].startswith("Could not check whether all cpp source files were read")
    assert data["databases_created"]["cpp"]["build_unchecked"] is True
