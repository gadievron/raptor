"""The closing summary of /agentic states only what was really done."""

import json
import sys
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from core.orchestration.joern_scan import JoernScanOutcome
from core.reporting.outcome import Gap, count_states
from core.sandbox.errors import SandboxDisableRefusedError, SandboxSetupError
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


@pytest.mark.parametrize("name", ["report.md", "findings.json"])
def test_only_the_files_of_the_completed_phase_are_named(tmp_path, name):
    """--out may be reused, and a failed phase may leave its files behind."""
    named = partial(_import_agentic()._sca_file, name, tmp_path)
    for folder in ("sca", "sca_deep"):
        (tmp_path / folder).mkdir()
        (tmp_path / folder / name).write_text("old")
    assert named({}, None) is None
    assert named(_COUNTS, None) == str(tmp_path / "sca" / name)
    assert named({}, object()) == str(tmp_path / "sca_deep" / name)
    (tmp_path / "sca" / name).unlink()
    assert named(_COUNTS, None) is None


# These tests go through the whole of /agentic, with the inventory and the report
# and, in some, the scanner programs. That takes seconds even on an idle computer.
_whole_command = pytest.mark.wall_budget(60)


def _whole_run(tmp_path, monkeypatch, capsys, analysed, *options, refusal=None, record=None, others=(), generated=None):
    """(closing list, report, output folder) of the real main(), with imported
    findings and a stand-in for the models. *record* gets what
    these were given and what the command showed."""
    module = _import_agentic()
    target, out = tmp_path / "target", tmp_path / "run"
    (target / ".git").mkdir(parents=True)
    for name in ("app.py", *others):
        (target / name).parent.mkdir(exist_ok=True)
        (target / name).write_text("print(1)\n")
    (out / "sca").mkdir(parents=True)
    (out / "sca" / "report.md").write_text("left by an earlier run")
    sarif = tmp_path / "found.sarif"
    sarif.write_text(json.dumps({"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "t", "rules": [{"id": "r"}]}},
        "results": [{"ruleId": "r", "message": {"text": "m"}, "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": name}, "region": {"startLine": 1}}}]} for name in ("app.py", *others)]}]}))

    record = {} if record is None else record

    def agent(command, *_args, **_options):
        record["command"] = command
        (out / "autonomous" / "autonomous_analysis_report.json").write_text(json.dumps(
            {"mode": "prep_only", "processed": 1, "analyzed": 0, "results": []}))
        return 0, "", ""

    row = {"finding_id": "SARIF-0000", "file_path": "app.py"}
    row.update({"is_true_positive": True, "is_exploitable": False} if analysed
               else {"error": "no answer", "error_type": "blocked"})
    row.update(record.pop("answer", {}))
    row.update(generated or {})
    monkeypatch.setattr("packages.llm_analysis.detect_llm_availability", lambda: SimpleNamespace(
        external_llm=True, claude_code=False, llm_available=True))
    def orchestrate(**given):
        record["max_findings"] = given["max_findings"]
        if refusal:  # no analysis could start
            given["refusal"].append(refusal)
            return None
        return {"results": [row], "exploits_generated": "exploit_code" in row,
                "patches_generated": "patch_code" in row,
                "orchestration": {"mode": "external_llm", "analysis_model": "stand-in",
                                  "findings_analysed": count_states([row])["analysed"], "findings_failed": 1 - analysed}}

    monkeypatch.setattr("packages.llm_analysis.orchestrator.orchestrate", orchestrate)
    monkeypatch.setattr("core.run.output._resolve_active_project", lambda: None)
    monkeypatch.setattr(module, "run_command_streaming", agent)
    monkeypatch.setattr(sys, "argv", ["raptor_agentic.py", "--repo", str(target), "--out", str(out),
                                      "--sarif", str(sarif), *options])
    code = module.main()
    shown = capsys.readouterr()
    record.update(out=shown.out, err=shown.err, code=code)
    closing = shown.out.split("RAPTOR has autonomously:")[1].split("Review the")[0]
    return closing, json.loads((out / "raptor_agentic_report.json").read_text()), out


@_whole_command
@pytest.mark.parametrize("limit", [None, 0, 3])
def test_the_limit_of_findings_reaches_both_parts_of_the_analysis(tmp_path, monkeypatch, capsys, limit):
    """None leaves the choice to them: 10 for models in the cloud, all for local ones."""
    monkeypatch.setattr("packages.sca.agent._find_sca_agent", lambda: None)
    options = [] if limit is None else ["--max-findings", str(limit)]
    record = {}
    _whole_run(tmp_path, monkeypatch, capsys, 1, "--no-joern-scan", *options, record=record)
    assert record["max_findings"] == limit
    command = record["command"]
    assert ("--max-findings" in command) == (limit is not None)
    if limit is not None:
        assert command[command.index("--max-findings") + 1] == str(limit)


@_whole_command
@pytest.mark.parametrize("sequential", [False, True])
def test_the_limits_of_the_model_calls_reach_the_sequential_analysis(tmp_path, monkeypatch, capsys, sequential):
    monkeypatch.setattr("packages.sca.agent._find_sca_agent", lambda: None)
    limits = ["--max-cost-usd", "2.5", "--max-seconds", "60.0", "--max-calls", "3", "--max-tokens", "900"]
    record = {}
    _whole_run(tmp_path, monkeypatch, capsys, 1, "--no-joern-scan", *limits,
               *["--sequential"] * sequential, record=record)
    command = record["command"]
    assert ("--prep-only" in command) != sequential
    given = [command[command.index(name) + 1] if name in command else None for name in limits[::2]]
    assert given == (limits[1::2] if sequential else [None] * 4)


@_whole_command
@pytest.mark.parametrize("sequential", [False, True])
def test_the_named_models_reach_the_sequential_analysis(tmp_path, monkeypatch, capsys, sequential):
    monkeypatch.setattr("packages.sca.agent._find_sca_agent", lambda: None)
    record = {}
    _whole_run(tmp_path, monkeypatch, capsys, 1, "--no-joern-scan", "--model", "a", "--model", "b",
               "--exploit-model", "c", "--judge", "d", *["--sequential"] * sequential, record=record)
    command = record["command"]
    passed_on = ["--sequential", "--model", "a", "--exploit-model", "c"]
    assert command[-len(passed_on):] == passed_on if sequential else not set(passed_on) & set(command)
    assert ("does not use: --model b, --judge d" in record["err"]) == sequential
    # The stand-in for the analysis only prepared the finding, as it does for a wrong name.
    assert ("not analysed: a model named with --model" in record["out"]) == sequential


@_whole_command
def test_the_spending_limit_reaches_the_first_and_the_last_pass(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("packages.sca.agent._find_sca_agent", lambda: None)
    limits = {}

    def stand_in(name):
        def helper_pass(**given):
            limits[name] = given["max_cost_usd"]
            return SimpleNamespace(ran=False, skipped_reason="stand-in", nothing_to_do=False)
        return helper_pass

    for name in ("run_understand_prepass", "run_validate_postpass"):
        monkeypatch.setattr(f"core.orchestration.{name}", stand_in(name))
    _whole_run(tmp_path, monkeypatch, capsys, 1, "--no-joern-scan", "--understand", "--validate",
               "--max-cost-usd", "2.5")
    assert limits == {"run_understand_prepass": 2.5, "run_validate_postpass": 2.5}


@_whole_command
def test_an_answer_without_a_verdict_is_no_true_positive(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("packages.sca.agent._find_sca_agent", lambda: None)
    record = {"answer": {"is_true_positive": None, "is_exploitable": None}}
    closing, report, _ = _whole_run(tmp_path, monkeypatch, capsys, 1, "--no-joern-scan", record=record)
    assert "True positives: " not in record["out"]
    assert "Unverdicted: 1 " in record["out"]
    assert "Analysed: 0 of 1" in record["out"]
    assert "Vulnerabilities were not analysed" in closing
    assert report["outcome"]["state"] == "partial"


@_whole_command
@pytest.mark.parametrize("analysed", [0, 1])
def test_closing_list_of_a_whole_run(tmp_path, monkeypatch, capsys, analysed):
    monkeypatch.setattr("packages.sca.agent._find_sca_agent", lambda: None)
    closing, report, _ = _whole_run(tmp_path, monkeypatch, capsys, analysed, "--no-joern-scan")
    assert ("\u2713 Analysed vulnerabilities" in closing) == bool(analysed), closing
    assert ("finding via stand-in" in closing) == bool(analysed), closing
    assert "findings via" not in closing
    assert (report["tools_used"]["sca"], report["phases"]["sca"]["completed"],
            report["outputs"]["sca_report"]) == (False, False, None)


@pytest.mark.fresh_process
@_whole_command
@pytest.mark.parametrize(("options", "state", "said"), [
    (("--exclude-dir", "vendor/*"), "ok", "2 findings were not analysed, because --exclude-dir leaves them out: vendor/* (2)."),
    (("--exclude-dir", "*"), "partial", "There were 3 findings, and --exclude-dir left out all of them"),
    (("--max-findings", "1"), "partial", "2 of 3 findings were not analysed"),
])
def test_what_the_user_leaves_out(tmp_path, monkeypatch, capsys, options, state, said):
    seen = {}
    everything = options[-1] == "*"
    closing, report, out = _whole_run(
        tmp_path, monkeypatch, capsys, True, *options, record=seen, others=("vendor/a.py", "vendor/b.py"),
        refusal=Gap("no findings.", "") if everything else None)
    assert (seen["code"], report["outcome"]["state"]) == (0, state)
    assert said in seen["out"] and ("NOT COMPLETE" in seen["out"]) == (state == "partial")
    assert ("--exclude-dir left out every finding" in closing) == everything
    assert "without --exclude-dir" not in seen["out"]
    assert "Uncategorised" not in seen["out"] and "pipeline bug" not in (out / "agentic-report.md").read_text()


@_whole_command
@pytest.mark.parametrize("problem", [None, OSError("disk full")])
def test_the_folders_named_at_the_end_hold_the_exploit_and_the_patch(tmp_path, monkeypatch, capsys, problem):
    monkeypatch.setattr("packages.sca.agent._find_sca_agent", lambda: None)
    if problem:
        monkeypatch.setattr("packages.llm_analysis.generated_code.write_text_atomically",
                            Mock(side_effect=problem))
    screen = {}
    _, report, out = _whole_run(tmp_path, monkeypatch, capsys, 1, "--no-joern-scan", record=screen,
                                generated={"exploit_code": "```c\nint main;\n```", "patch_code": "-a\n+b"})
    folders = {name: out / "autonomous" / name for name in ("exploits", "patches")}
    for name, folder in folders.items():
        assert (f"{name.capitalize()}: {folder}/" in screen["out"]) == (problem is None)
        assert report["outputs"][f"{name}_directory"] == (None if problem else str(folder))
    if problem:
        assert "disk full" in screen["out"] and "only in orchestrated_report.json" in screen["out"]
    else:
        assert (folders["exploits"] / "SARIF-0000_exploit.c").read_text() == "int main;\n"
        assert (folders["patches"] / "SARIF-0000_patch.md").is_file()


@_whole_command
def test_the_exploit_of_an_earlier_run_is_not_named_as_a_result(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("packages.sca.agent._find_sca_agent", lambda: None)
    old = tmp_path / "run" / "autonomous" / "exploits" / "SARIF-0000_exploit.c"
    old.parent.mkdir(parents=True)
    old.write_text("int main;")
    screen = {}
    _, report, _ = _whole_run(tmp_path, monkeypatch, capsys, 1, "--no-joern-scan", record=screen)
    assert "Exploits: " not in screen["out"] and report["outputs"]["exploits_directory"] is None
    assert [path.name for path in old.parent.iterdir()] == [old.name + ".previous"]


@pytest.mark.parametrize(("code", "metrics", "stderr", "problem"), [
    (0, _COUNTS, "a warning", ""),
    (0, {}, "", "it ended without a summary"),
    (-9, {}, "", "exit code -9"),
    (1, {}, "starting\nno parser\x1b[2J\n", "no parser\\x1b[2J"),
])
def test_dependency_scan_without_a_result_has_a_reason(code, metrics, stderr, problem):
    module = _import_agentic()
    assert module._sca_problem(code, metrics, stderr) == problem
    assert module._sca_phase(True, metrics, None, problem).get("error", "") == problem


def test_refusal_that_ends_the_run_is_not_a_failed_dependency_scan():
    with pytest.raises(SandboxDisableRefusedError):
        _import_agentic()._sca_refusal(SandboxDisableRefusedError("not allowed"))


@pytest.mark.fresh_process
@_whole_command
@pytest.mark.parametrize(("option", "answer", "reason"), [
    ("--no-sandbox", (1, "", "no parser"), "no parser"),
    ("--no-exploits", OSError("no room"), "no room"),
    ("--sca", OSError("no manifest"), "no manifest"),
    ("--no-codeql", SandboxSetupError("no namespaces"),
     "the sandbox could not start: no namespaces"),
], ids=["scan fails", "scan cannot start", "deep scan fails", "sandbox refuses"])
def test_failed_dependency_scan_never_reads_as_clean(
        tmp_path, monkeypatch, capsys, option, answer, reason):
    """The run's sandbox choice, handed to the agent, would open a second sandbox there."""
    from core.sandbox import state

    for name in ("_cli_sandbox_profile", "_cli_sandbox_disabled", "_cli_sandbox_disable_consent"):
        monkeypatch.setattr(state, name, getattr(state, name))
    monkeypatch.setattr("core.sandbox.disable_consent.resolve_disable_consent", lambda: "nonce")
    agent = tmp_path / "agent.py"
    agent.write_text("")
    monkeypatch.setattr("packages.sca.agent._find_sca_agent", lambda: agent)
    launches = []

    def scan(*_args, **options):
        launches.append(options)
        if isinstance(answer, BaseException):
            raise answer
        return answer

    monkeypatch.setattr("packages.sca.agent.run_sca_subprocess", scan)
    monkeypatch.setattr("packages.sca.pipeline.run_sca", scan)
    shown = {}
    closing, report, out = _whole_run(
        tmp_path, monkeypatch, capsys, 1, "--no-joern-scan", option, record=shown)

    assert len(launches) == 1
    assert launches == [{}] or option == "--sca"
    assert ("The dependency scan stays in its sandbox; --sandbox none does not apply to it."
            in shown["out"]) == (option == "--no-sandbox")
    # The other scans have a result, so the run itself counts as finished.
    assert shown["code"] == 0
    assert f"Dependency scan failed: {reason}\n" in shown["err"]
    assert "does not mean that the dependencies are safe" in shown["err"]
    # The deep scan starts only after this summary of the scanners.
    assert ("SCA: failed, no dependency findings" in shown["out"]) == (option != "--sca")
    assert "SCA complete" not in shown["out"]
    assert "\u26a0 Dependencies were not analysed" in closing
    assert (report["phases"]["sca"]["completed"], report["phases"]["sca"]["error"]) == (
        False, reason)
    named = f"The dependency check (SCA) failed: {reason}."
    assert named in [gap["what"] for gap in report["outcome"]["gaps"]]
    assert named in (out / "agentic-report.md").read_text()


@_whole_command
@pytest.mark.parametrize("deep", [False, True], ids=["default agent", "deep phase"])
def test_closing_list_names_the_sca_and_joern_phases(tmp_path, monkeypatch, capsys, deep):
    from core.orchestration import joern_scan

    counts = {**_COUNTS, "deps_analysed": 7}
    agent = tmp_path / "agent.py"
    agent.write_text("")
    monkeypatch.setattr("packages.sca.agent._find_sca_agent", lambda: None if deep else agent)
    def sca_subprocess(_agent, _target, output_dir, **_options):
        (output_dir / "findings.json").write_text("[]")
        return 0, json.dumps(counts), ""

    monkeypatch.setattr("packages.sca.agent.run_sca_subprocess", sca_subprocess)

    def run_sca(*, output_dir, **_options):
        (output_dir / "report.md").write_text("deep")
        (output_dir / "findings.json").write_text("[]")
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
    folder = out / ("sca_deep" if deep else "sca")
    assert report["outputs"]["sca_report"] == str(folder / "report.md")
    assert report["outputs"]["sca_findings"] == str(folder / "findings.json")


@_whole_command
def test_findings_nobody_analysed_stay_in_every_output(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("packages.sca.agent._find_sca_agent", lambda: None)
    record = {}
    monkeypatch.setattr("core.run.complete_run", lambda _out, extra=None, **_: record.update(extra))

    closing, report, out = _whole_run(
        tmp_path, monkeypatch, capsys, 0, "--no-joern-scan",
        refusal=Gap("no usable model is set up.", "Set an API key."))

    assert "Vulnerabilities were not analysed" in closing
    assert report["outcome"]["state"] == "partial"
    assert report["outcome"]["counts"] == {
        "total": 1, "analysed": 0, "settled": 0, "failed": 0, "not_analysed": 1, "left_out": 0}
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


_CRASH = "import sys; print('MemoryError: no room', file=sys.stderr); sys.exit(1)"
_WRITE = ("import json, os, pathlib, signal, sys; d = pathlib.Path(sys.argv[1]); d.mkdir(parents=True, exist_ok=True); "
          "found = json.dumps({'version': '2.1.0', 'runs': [{'tool': {'driver': {'name': 't', 'rules': [{'id': 'r'}]}}, "
          "'results': [{'ruleId': 'r', 'message': {'text': 'm'}, 'locations': [{'physicalLocation': {"
          "'artifactLocation': {'uri': 'app.py'}, 'region': {'startLine': 1}}}]}]}]}); ")
_METRICS = "(d / 'scan_metrics.json').write_text(json.dumps({'total_findings': 1, 'execution_status': 'ok'})); "
_SCANNERS = {
    "ok": _WRITE + _METRICS + "(d / 'combined.sarif').write_text(found)",
    "crash": _CRASH,
    "no pack": "raise SystemExit(4)",
    "slow": "import time; time.sleep(60)",
    "killed": "import os; os.kill(os.getpid(), 9)",
    "no metrics": _WRITE + "(d / 'combined.sarif').write_text(found)",
    "half metrics": _WRITE + "(d / 'scan_metrics.json').write_text('{\"total_find')",
    "half sarif": _WRITE + _METRICS + "(d / 'combined.sarif').write_text(found[:40])",
    "empty sarif": _WRITE + _METRICS + "(d / 'combined.sarif').write_text('{\"runs\": []}')",
}
_SCANNERS["names the file"] = _SCANNERS["ok"].replace("'app.py'", "sys.argv[2] + '/app.py'")
_REPORT = ("(d / 'codeql_report.json').write_text(json.dumps({'execution_status': 'ok', "
           "'languages_detected': {'python': 1}, 'sarif_files': [str(d / 'c.sarif')], 'total_findings': 1}))")
_CODEQL = {
    "ok": _WRITE + "(d / 'c.sarif').write_text(found); " + _REPORT,
    "crash": _CRASH,
    "killed": _SCANNERS["killed"],
    "no report": "pass",
    "half sarif": _WRITE + "(d / 'c.sarif').write_text(found[:40]); " + _REPORT,
}


def _run_with_scanners(tmp_path, monkeypatch, semgrep, codeql, record, sca=None, model=False, git="target/.git"):
    """Only the two scanner programs are replaced; /agentic starts and reads them itself."""
    import subprocess

    module = _import_agentic()
    target, out = tmp_path / "target", tmp_path / "run"
    target.mkdir()
    if git:
        (tmp_path / git).mkdir()
    (target / "app.py").write_text("print(1)\n")
    real = subprocess.Popen

    def popen(command, *args, **options):
        record.setdefault("started", []).append(" ".join(map(str, command)) if isinstance(command, list) else command)
        if isinstance(command, list) and any("static-analysis/scanner.py" in str(part) for part in command):
            command = [sys.executable, "-c", _SCANNERS[semgrep], str(out / "scan"),
                       command[command.index("--repo") + 1]]
        elif isinstance(command, list) and any("codeql/agent.py" in str(part) for part in command):
            command = [sys.executable, "-c", _CODEQL[codeql], str(out / "codeql")]
        return real(command, *args, **options)

    monkeypatch.setattr(module.subprocess, "Popen", popen)
    monkeypatch.setattr("packages.sca.agent._find_sca_agent", lambda: sca and Path(__file__))
    monkeypatch.setattr("packages.sca.agent.run_sca_subprocess", sca)
    monkeypatch.setattr("packages.llm_analysis.detect_llm_availability", lambda: SimpleNamespace(
        external_llm=model, claude_code=False, llm_available=model))
    monkeypatch.setattr("core.run.output._resolve_active_project", lambda: None)
    monkeypatch.setattr("core.run.complete_run", lambda _out, extra=None, **_: record.update(extra))
    monkeypatch.setattr("core.run.fail_run", lambda _out, reason=None, **_: record.update(failed=reason))
    monkeypatch.setattr(sys, "argv", ["raptor_agentic.py", "--repo", str(target), "--out", str(out), "--codeql",
                                      "--no-joern-scan", "--phase-timeout", "3" if semgrep == "slow" else "120"])
    return module.main(), out


@_whole_command
@pytest.mark.parametrize(("semgrep", "codeql", "said", "marker"), [
    ("crash", "ok", "Semgrep did not finish (exit code 1: MemoryError: no room). Its findings are missing",
     "semgrep_failed"),
    ("no pack", "ok", "no rule pack gave a usable result", "semgrep_failed"),
    ("slow", "ok", "it was stopped after 3 s (--phase-timeout)", "semgrep_timeout"),
    ("killed", "ok", "Semgrep did not finish (stopped by signal 9)", "semgrep_failed"),
    ("no metrics", "ok", "scan_metrics.json is missing or not complete", "semgrep_failed"),
    ("half metrics", "ok", "scan_metrics.json is missing or not complete", "semgrep_failed"),
    ("half sarif", "ok", "combined.sarif is missing or cannot be read", "semgrep_failed"),
    ("empty sarif", "ok", "combined.sarif is empty, but 1 finding(s) were recorded", "semgrep_failed"),
    ("ok", "crash", "CodeQL failed. It has no results in this scan: exit code 1", ""),
    ("ok", "killed", "CodeQL failed. It has no results in this scan", ""),
    ("ok", "no report", "CodeQL failed. It has no results in this scan", ""),
    ("ok", "half sarif", "c.sarif is missing or cannot be read", ""),
])
def test_a_lost_scanner_is_named_when_the_other_goes_on(tmp_path, monkeypatch, capsys, semgrep, codeql, said, marker):
    record = {}
    _code, out = _run_with_scanners(tmp_path, monkeypatch, semgrep, codeql, record)

    console = capsys.readouterr().out
    closing = console.split("RAPTOR has autonomously:")[1]
    lost, good = ("semgrep", "codeql") if codeql == "ok" else ("codeql", "semgrep")
    names = {"semgrep": "Semgrep", "codeql": "CodeQL"}
    assert "NOT COMPLETE" in console
    assert said in closing
    assert f"Scanned with {names[lost]}" not in console
    assert f"Scanned with {names[good]}" in closing
    assert said in (out / "agentic-report.md").read_text().split("## Summary")[0]
    assert said in (out / "summary.md").read_text()
    report = json.loads((out / "raptor_agentic_report.json").read_text())
    scanning = report["phases"]["scanning"]
    assert said in scanning["error"]
    assert (scanning[lost]["enabled"], scanning[lost]["completed"], report["tools_used"][lost]) == (True, False, False)
    assert (scanning[good]["enabled"], scanning[good]["completed"], report["tools_used"][good]) == (True, True, True)
    assert record["execution_status"] == "partial"
    assert said in record["missing_coverage"]
    assert not marker or json.loads((out / f".{marker}").read_text()) == record[marker]
    assert marker != "semgrep_failed" or record[marker]["exit_code"] is not None
    lost_count, good_count = scanning[lost]["findings"], scanning[good]["findings"]
    shown = f"at least {lost_count} (not complete)" if lost_count else "did not finish"
    assert f"     {names[lost]}: {shown}\n" in console
    assert f"     {names[good]}: {good_count}\n" in console
    for name in ("agentic-report.md", "summary.md"):
        text = (out / name).read_text()
        assert shown in text
        assert f"| {names[lost]} | 0 |" not in text
        assert f"{names[lost]}: 0" not in text


@pytest.mark.parametrize(("metrics", "complete", "shown"), [
    ({"total_findings": 0}, True, 0),
    ({"total_findings": 3}, True, 3),
    ({"total_findings": 3}, False, "at least 3 (not complete)"),
    ({"total_findings": 0}, False, "not complete"),
    ({"total_findings": 1, "execution_status": "error"}, False, "did not finish"),
    ({}, False, "did not finish"),
    (None, False, "did not finish"),
])
def test_an_unfinished_scanner_never_shows_a_bare_number(metrics, complete, shown):
    assert _import_agentic()._scanner_count(metrics, complete=complete) == shown


@_whole_command
@pytest.mark.parametrize(("semgrep", "codeql"), [("crash", "crash"), ("killed", "no report"), ("half sarif", "half sarif")])
def test_a_run_without_any_scanner_result_fails(tmp_path, monkeypatch, capsys, semgrep, codeql):
    record = {}
    with pytest.raises(SystemExit) as stopped:
        _run_with_scanners(tmp_path, monkeypatch, semgrep, codeql, record)
    assert stopped.value.code == 1
    assert "No scanner gave results. Semgrep" in record["failed"]
    assert "CodeQL" in record["failed"]
    assert "findings_count" not in record


@_whole_command
def test_findings_of_the_dependency_check_survive_the_loss_of_both_scanners(tmp_path, monkeypatch, capsys):
    def sca(*_args, **_options):
        folder = tmp_path / "run" / "sca"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "findings.sarif").write_text(json.dumps({"version": "2.1.0", "runs": [{
            "tool": {"driver": {"name": "raptor-sca", "rules": [{"id": "r"}]}},
            "results": [{"ruleId": "r", "message": {"text": "m"}, "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "app.py"}, "region": {"startLine": 1}}}]}]}]}))
        return 0, '{"vuln_findings": 1, "deps_analysed": 1}', ""

    record = {}
    _run_with_scanners(tmp_path, monkeypatch, "crash", "crash", record, sca)
    console = capsys.readouterr().out
    assert "NOT COMPLETE" in console
    assert "     Semgrep: did not finish\n" in console
    assert "     CodeQL: did not finish\n" in console
    assert record["findings_count"] == 1
    assert "Semgrep did not finish" in record["missing_coverage"]
    assert "CodeQL failed" in record["missing_coverage"]


@_whole_command
def test_both_scanners_ok(tmp_path, monkeypatch, capsys):
    record = {}
    _run_with_scanners(tmp_path, monkeypatch, "ok", "ok", record)
    closing = capsys.readouterr().out.split("RAPTOR has autonomously:")[1]
    assert "\u2713 Scanned with Semgrep" in closing
    assert "\u2713 Scanned with CodeQL" in closing


@_whole_command
@pytest.mark.parametrize("git", [None, ".git"], ids=["no repository", "folder of a repository"])
def test_a_folder_without_git_is_scanned_where_it_is(tmp_path, monkeypatch, capsys, git):
    record, copies = {}, Mock(side_effect=AssertionError("the target was copied"))
    monkeypatch.setattr("shutil.copytree", copies)
    code, out = _run_with_scanners(tmp_path, monkeypatch, "names the file", "ok", record, git=git)
    target = tmp_path / "target"
    assert code == 0 and not copies.called
    given = [line.split("--repo ")[1].split()[0] for line in record["started"] if "--repo " in line]
    assert len(given) >= 2 and set(given) == {str(target)}
    assert "git repository" not in capsys.readouterr().out
    report = json.loads((out / "raptor_agentic_report.json").read_text())
    assert report["repository"] == str(target)
    assert f"Target: {target}" in (out / "summary.md").read_text()
    assert json.loads((out / "scan/combined.sarif").read_text())["runs"][0]["results"][0]["locations"][0][
        "physicalLocation"]["artifactLocation"]["uri"] == f"{target}/app.py"


def _with_a_failing_check(monkeypatch, error):
    def fail(**_kwargs):
        raise error
    monkeypatch.setattr("packages.exploitability_validation.run_validation_phase", fail)


@_whole_command
def test_a_failed_check_before_the_analysis_keeps_the_scan_findings(tmp_path, monkeypatch, capsys):
    record = {}
    _with_a_failing_check(monkeypatch, ValueError("broken check"))

    code, out = _run_with_scanners(tmp_path, monkeypatch, "ok", "ok", record)

    said = "The check of the findings before the analysis did not finish: ValueError: broken check."
    report = json.loads((out / "raptor_agentic_report.json").read_text())
    assert code == 0 and "failed" not in record
    assert report["findings"] and report["outcome"]["state"] == "partial"
    assert record["execution_status"] == "partial" and said in record["missing_coverage"]
    assert said in (out / "agentic-report.md").read_text()
    assert said in capsys.readouterr().out.split("This run is not complete.")[1]


@_whole_command
def test_a_failed_check_without_any_finding_is_a_failure(tmp_path, monkeypatch):
    record = {}
    _with_a_failing_check(monkeypatch, ValueError("broken check"))
    monkeypatch.setattr("core.sarif.parser.parse_sarif_findings", lambda *_args, **_options: [])

    with pytest.raises(SystemExit) as ended:
        _run_with_scanners(tmp_path, monkeypatch, "ok", "ok", record)

    assert ended.value.code == 1
    assert "no finding could be listed" in record["failed"]
    assert "broken check" in (tmp_path / "run" / "agentic-report.md").read_text()


@_whole_command
def test_a_refusal_that_ends_the_run_comes_after_the_report(tmp_path, monkeypatch):
    from core.sandbox.errors import SandboxSetupError
    record = {}
    _with_a_failing_check(monkeypatch, SandboxSetupError("no confirmation", setup_category="!"))

    with pytest.raises(SandboxSetupError):
        _run_with_scanners(tmp_path, monkeypatch, "ok", "ok", record, model=True)

    report = json.loads((tmp_path / "run" / "raptor_agentic_report.json").read_text())
    written = (tmp_path / "run" / "agentic-report.md").read_text()
    assert report["findings"] and "execution_status" not in record
    assert "no confirmation" in written
    assert any("codeql/agent.py" in command for command in record["started"])
    assert not any("llm_analysis/agent.py" in command for command in record["started"])
    assert "Not started, because the run had to stop:" in written
    assert "the preparation of the findings" in written


@_whole_command
@pytest.mark.parametrize("nothing_to_do", [True, False], ids=["no finding calls for it", "it could not start"])
def test_a_validation_without_anything_to_do_is_no_gap(tmp_path, monkeypatch, capsys, nothing_to_do):
    from core.orchestration.agentic_passes import PostpassResult

    monkeypatch.setattr("packages.sca.agent._find_sca_agent", lambda: None)
    monkeypatch.setattr("core.orchestration.run_validate_postpass", lambda **_: PostpassResult(
        ran=False, skipped_reason="the reason", nothing_to_do=nothing_to_do))
    _closing, report, _out = _whole_run(tmp_path, monkeypatch, capsys, 1, "--no-joern-scan", "--validate")
    named = "The validation (--validate) did not finish: the reason." in json.dumps(report["outcome"])
    assert named is not nothing_to_do


@_whole_command
def test_missing_call_edges_are_named_at_the_start_and_at_the_end(tmp_path, monkeypatch, capsys):
    notice = "--binary-edges: the program radare2 (r2) is missing"
    monkeypatch.setattr("core.analysis.binary_oracle_cli.missing_edges_notice", lambda _args: notice)
    monkeypatch.setattr("packages.sca.agent._find_sca_agent", lambda: None)
    shown = {}

    _whole_run(tmp_path, monkeypatch, capsys, 1, "--no-joern-scan", "--binary-edges", record=shown)

    assert notice in shown["err"]
    assert notice in shown["out"].split("RAPTOR AGENTIC WORKFLOW")[1]
