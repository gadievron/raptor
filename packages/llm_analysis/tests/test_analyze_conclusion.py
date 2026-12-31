"""``/analyze`` says which findings have no answer, why, and what to do about it."""
import json
import shutil
import socket
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

import packages.llm_analysis.agent as agent_mod
from core.llm.task_types import TaskType
from core.reporting.outcome import Gap
from core.sandbox import SandboxSetupError
from core.testing.stand_in_account import stand_in_interpreter
from packages.llm_analysis import conclusion, orchestrator
from packages.llm_analysis.conclusion import conclude, finish, nothing_analysed

_REPO = Path(__file__).resolve().parents[3]
_ANSWER = {"is_true_positive": False, "is_exploitable": False, "exploitability_score": 0.0,
           "reasoning": "The value is fixed.", "severity_assessment": "low",
           "attack_scenario": "None.", "prerequisites": "None.", "impact": "None.", "remediation": "None.",
           "confidence": "high", "ruling": "false_positive", "dataflow_summary": "None.", "vuln_type": "other"}


def _sarif(path, lines, files=()):
    path.write_text(json.dumps({"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "Semgrep OSS", "rules": [{"id": "r"}]}},
        "results": [{"ruleId": "r", "message": {"text": "m"}, "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": name}, "region": {"startLine": line}}}]}
            for name, line in ([(name, 1) for name in files] or [("app.py", line) for line in lines])]}]}))
    return path


class _Model:
    """Answers with the entries of *script* in turn; an exception is raised."""

    def __init__(self, script):
        self.script = list(script)
        self.config = SimpleNamespace(primary_model=SimpleNamespace(
            provider="mistral", model_name="m", cost_per_1k_tokens=0, api_base=None))

    def generate_structured(self, **_request):
        answer = self.script.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return dict(answer), "{}"

    def get_stats(self):
        return {"total_cost": 0.0, "total_requests": 0}


@pytest.fixture
def analyze(tmp_path, monkeypatch, capsys):
    """Runs the program behind ``/analyze`` with the given answers of a model."""
    repo, out = tmp_path / "repo", tmp_path / "out"
    repo.mkdir()
    (repo / "app.py").write_text("".join(f"value_{n} = {n}\n" for n in range(9)))
    monkeypatch.delenv("CLAUDECODE", raising=False)
    monkeypatch.setattr(agent_mod, "detect_llm_availability",
                        lambda: SimpleNamespace(external_llm=True, claude_code=False, llm_available=True))

    def run(answers, *options, lines=(1, 4), files=(), sarif=None, target=repo):
        for name in files:
            (repo / name).parent.mkdir(exist_ok=True)
            (repo / name).write_text("value = 1\n")
        if answers is None:
            monkeypatch.setattr(agent_mod, "LLMConfig", lambda: SimpleNamespace(primary_model=None))
        else:
            model = _Model(answers)
            monkeypatch.setattr(agent_mod, "LLMConfig", lambda: model.config)
            monkeypatch.setattr(agent_mod, "build_llm_client", lambda _config: model)
        sarif = sarif or _sarif(tmp_path / "found.sarif", lines, files)
        monkeypatch.setattr("sys.argv", [
            "agent.py", "--repo", str(target), "--sarif", str(sarif), "--out", str(out), "--no-exploits",
            "--no-patches", "--no-journal", "--no-checker-synthesis", *options])
        code = agent_mod.main()
        return code, capsys.readouterr().out, json.loads((out / "autonomous_analysis_report.json").read_text())

    return run


def _failed(said):
    return RuntimeError("Structured generation failed for all cloud models (tried 1 model(s))."
                        f"\nLast error: {said}\n→ Inspect the reported cause and selected model configuration")


@pytest.mark.parametrize(("said", "advice"), [
    ("Connection error.", "Check the network connection"),
    ("Request timed out.", "Check the network connection"),
    ("Error code: 401 - invalid api key", "Check that the API key"),
    ("Error code: 429 - too many requests", "Wait until your limit"),
    ("Your credit balance is too low", "Wait until your limit"),
    ("the model does not exist", "Check that the model can be reached"),
])
def test_no_answer_at_all_is_a_failure_with_its_reason(analyze, said, advice):
    code, shown, report = analyze([_failed(said)] * 2)
    assert code == 1
    assert "No finding was analysed" in shown
    assert f"2 of 2 findings were not analysed: the call to the model failed ({said.rstrip('.')})." in shown
    assert f"What to do: {advice}" in shown
    assert report["execution_status"] == "failed" and said.rstrip(".") in report["missing_coverage"]
    assert report["next_steps"][0].startswith(advice)


def test_some_answers_make_it_partial(analyze):
    code, shown, report = analyze([_ANSWER, _failed("Connection error.")])
    assert (code, report["execution_status"], report["analyzed"]) == (0, "partial", 1)
    assert "This analysis is not complete" in shown and "1 of 2 findings was not analysed" in shown


def test_answers_for_everything_need_no_explanation(analyze):
    code, shown, report = analyze([_ANSWER] * 2)
    assert (code, report["execution_status"]) == (0, "ok")
    assert "not analysed" not in shown and "What to do" not in shown


@pytest.mark.parametrize("answers", [[], None])
def test_no_findings_is_a_success(analyze, answers):
    code, shown, report = analyze(answers, lines=())
    assert (code, report["execution_status"]) == (0, "ok")
    assert "not analysed" not in shown


def test_findings_beyond_the_limit_are_named(analyze):
    code, shown, report = analyze([_ANSWER], "--max-findings", "1", lines=(1, 4, 8))
    assert (code, report["execution_status"]) == (0, "partial")
    assert "2 of 3 findings were not analysed" in shown and "--max-findings 1" in shown


def test_findings_left_out_by_the_user_are_a_note(analyze):
    code, shown, report = analyze([_ANSWER], "--exclude-dir", "vendor/*", files=("app.py", "vendor/a.py", "vendor/b.py"))
    assert (code, report["execution_status"]) == (0, "ok")
    assert "2 findings were not analysed, because --exclude-dir leaves them out: vendor/* (2)." in shown
    assert "What to do" not in shown and "not complete" not in shown
    assert "vendor/* (2)" in report["left_out"][0]


def test_leaving_out_every_finding_is_no_clean_result(analyze):
    code, shown, report = analyze([], "--exclude-dir", "none/*", "--exclude-dir", "*.py")
    assert (code, report["execution_status"]) == (1, "failed")
    assert "There were 2 findings, and --exclude-dir left out all of them" in shown and "*.py (2)" in shown
    assert "none/*" not in shown


def test_no_model_is_told_in_words(analyze, monkeypatch):
    code, shown, report = analyze(None)
    assert (code, report["execution_status"], len(report["results"])) == (1, "failed", 2)
    assert "no usable model is set up" in shown and "Set an API key" in shown
    monkeypatch.setenv("CLAUDECODE", "1")
    code, shown, report = analyze(None)
    assert (code, report["execution_status"]) == (0, "prepared")
    assert "Ask Claude to analyse the findings in" in shown


def test_a_wrong_folder_and_a_wrong_file_are_named(analyze, tmp_path):
    (tmp_path / "other").mkdir()
    code, shown, _report = analyze([], target=tmp_path / "other")
    assert code == 1 and "the source file cannot be read" in shown and "--repo" in shown
    for text in (None, "{"):
        if text:
            (tmp_path / "lost.sarif").write_text(text)
        code, shown, _report = analyze([], sarif=tmp_path / "lost.sarif")
        assert code == 1 and "lost.sarif were not analysed: the file cannot be read" in shown


@pytest.mark.parametrize("text", [None, "{", "[]", '{"findings": 1}'])
def test_a_findings_file_that_cannot_be_used_is_refused(tmp_path, monkeypatch, capsys, text):
    path = tmp_path / "findings.json"
    if text:
        path.write_text(text)
    monkeypatch.setattr("sys.argv", ["agent.py", "--repo", str(tmp_path), "--findings", str(path)])
    with pytest.raises(SystemExit) as ended:
        agent_mod.main()
    said = capsys.readouterr().err
    assert ended.value.code == 2 and "The file given with --findings" in said and "findings.json" in said


def test_an_error_without_a_text_is_named_by_its_kind(analyze):
    _code, shown, _report = analyze([TimeoutError()] * 2)
    assert "the call to the model failed (TimeoutError)" in shown and "Check the network" in shown


def test_preparing_only_is_no_failure(analyze):
    code, shown, _report = analyze([], "--prep-only")
    assert code == 0 and "not analysed" not in shown


@pytest.mark.parametrize("results", [None, [{"finding_id": "x", "error": "Connection error.", "status": "error"}]])
def test_the_parallel_analysis_follows_the_same_rule(analyze, monkeypatch, results):
    def orchestrate(*, refusal, **_options):
        if results:
            return {"mode": "orchestrated", "results": results}
        refusal.append(Gap("the reason.", "The remedy."))
        return None

    monkeypatch.setattr(orchestrator, "build_llm_config_from_flags", lambda **_flags: object())
    monkeypatch.setattr(orchestrator, "orchestrate", orchestrate)
    code, shown, _report = analyze([], "--model", "m")
    assert code == 1
    for text in ("Connection error", "Check the network") if results else ("2 of 2", "the reason", "The remedy"):
        assert text in shown


def test_a_sandbox_that_cannot_start_ends_with_its_own_error(capsys):
    refused = SandboxSetupError("no namespaces", "Allow them.")
    outcome = conclude([{"finding_id": "x"}], {})
    with pytest.raises(SandboxSetupError):
        finish(outcome, refused)
    assert "No finding was analysed" in capsys.readouterr().out
    some = conclude([{"finding_id": "x"}, {"is_true_positive": True}], {})
    assert not nothing_analysed(some) and finish(some, refused) == 0


def test_an_answer_without_a_verdict_is_named():
    [gap] = conclude([{"analysis": {"reasoning": "unsure"}}], {}).gaps
    assert "no usable answer" in gap.what


def test_the_reason_cannot_write_to_the_terminal(capsys):
    conclusion.show(conclude([{"error": "\x1b]0;x\x07 failed"}], {}))
    assert "\x1b" not in capsys.readouterr().out


@pytest.mark.slow
@pytest.mark.parametrize("options", [(), ("--model", "mistral-large-latest")])
def test_the_real_command_tells_that_the_model_cannot_be_reached(tmp_path, options):
    if not shutil.which("sh"):
        pytest.skip("needs a shell")
    home, repo = tmp_path / "home", tmp_path / "repo"
    (home / ".config" / "raptor").mkdir(parents=True, mode=0o700)
    repo.mkdir()
    (repo / "app.py").write_text("value = 1\n")
    python = stand_in_interpreter(tmp_path / "python", home)
    config = home / ".config" / "raptor" / "models.json"
    config.write_text(json.dumps({"models": [
        {"provider": "mistral", "model": "mistral-large-latest", "api_key": "not-a-real-key", "role": "analysis"}]}))
    config.chmod(0o600)
    with socket.create_server(("127.0.0.1", 0)) as closed:
        proxy = f"http://127.0.0.1:{closed.getsockname()[1]}"
    done = subprocess.run(
        [str(python), str(_REPO / "raptor.py"), "analyze", "--repo", str(repo), "--out", str(tmp_path / "out"),
         "--sarif", str(_sarif(tmp_path / "found.sarif", (1,))), *options],
        env={"HOME": str(home), "TMPDIR": str(tmp_path), "LANG": "C.UTF-8", "PATH": f"{python.parent}:/usr/bin:/bin",
             "HTTPS_PROXY": proxy, "HTTP_PROXY": proxy, "OLLAMA_HOST": "http://127.0.0.1:9",
             "SAGE_OLLAMA_URL": "http://127.0.0.1:9", "PYTHONDONTWRITEBYTECODE": "1"},
        cwd=home, text=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=240, check=False)
    assert done.returncode == 1, done.stdout + done.stderr
    assert "The only finding was not analysed: the call to the model failed" in done.stdout
    if options:
        assert "for mistral-large-latest." in done.stdout
    assert "What to do: Check the network connection" in done.stdout
    assert "weakened" not in done.stdout + done.stderr


def test_the_limits_of_the_model_calls_are_used(analyze, monkeypatch):
    used = []
    set_limits = orchestrator.apply_run_limits
    monkeypatch.setattr(orchestrator, "apply_run_limits",
                        lambda config, args: (set_limits(config, args), used.append(config)))
    analyze([_ANSWER], "--max-cost-usd", "2.5", "--max-calls", "3", lines=(1,))
    [config] = used
    assert (config.max_cost_per_scan, config.max_calls_per_scan) == (2.5, 3)
    assert not hasattr(config, "max_seconds_per_scan")


@pytest.fixture
def named_models(analyze, monkeypatch):
    """Runs ``analyze`` with models.json entries; returns the result and the configurations used."""
    from core.llm import config as llm_config

    entries = [{"provider": "mistral", "model": name, "api_key": "not-a-real-key"} for name in ("one", "two", "three")]
    monkeypatch.setattr(llm_config, "_get_configured_models", lambda: entries)
    monkeypatch.setattr(llm_config, "set_operator_primary_override", lambda _model: None)

    def run(*options):
        used = []
        usable = agent_mod.AutonomousSecurityAgentV2._usable_llm_config
        monkeypatch.setattr(agent_mod.AutonomousSecurityAgentV2, "_usable_llm_config",
                            staticmethod(lambda given, found: (used.append(given), usable(given, found))[1]))
        monkeypatch.setattr(orchestrator, "orchestrate", lambda **_options: pytest.fail("not one after another"))
        return analyze([_ANSWER], "--sequential", *options, lines=(1,)), used

    return run


def test_one_after_another_uses_the_named_models(named_models):
    (code, _shown, report), [config] = named_models(
        "--model", "mistral/two", "--exploit-model", "mistral/three", "--max-calls", "3")
    assert code == 0 and report["mode"] == "full"
    assert config.primary_model.model_name == "two" and config.fallback_models == []
    assert config.get_model_for_task(TaskType.ANALYSE).model_name == "two"
    assert config.get_model_for_task(TaskType.GENERATE_CODE).model_name == "three"
    assert config.max_calls_per_scan == 3


@pytest.mark.parametrize("option", ["--model", "--exploit-model"])
def test_a_name_that_is_no_model_is_not_replaced(named_models, option):
    first = [] if option == "--model" else ["--model", "mistral/one"]
    (code, shown, report), _used = named_models(*first, option, "nothing-like-this")
    assert code == 1 and report["mode"] == "prep_only"
    assert "a model named with --model or --exploit-model cannot be used" in shown and "Correct the name" in shown


def test_the_models_that_are_not_used_are_named(capsys):
    from packages.llm_analysis.cli import build_parser, tell_models_left_out

    given = ["--repo", "x", "--model", "a", "--model", "b", "--judge", "c"]
    tell_models_left_out(build_parser().parse_args(given))
    assert capsys.readouterr().err == ""
    tell_models_left_out(build_parser().parse_args([*given, "--sequential"]))
    told = capsys.readouterr().err
    assert "--model b, --judge c" in told and "--model a" not in told
