"""The callee re-review asks only reviewed functions for their review record.

Triage records some functions as clean without a model review. They owe no
publication record, and asking for one ended the whole audit. A reviewed
function whose record is missing must still end it.
"""
from __future__ import annotations

from contextlib import ExitStack
import json
import logging
import sys
import threading

import pytest

from core.audit import (
    callee_assessment_context as bundles, capabilities, orchestrator as orch,
    ordinary_primary_publication as publication, triage)
from core.audit import ready_review_context as _bound_before_any_patch  # noqa: F401
from core.audit.deepen_reporting import reporting_annotations
from core.audit.llm_review import make_review_fn
from core.audit.primary_review_input import SourceFoundationUnavailable
from core.audit.review_availability import (
    CALL_GRAPH_MISSING, CALLEE_FOLLOW_UP_INTERRUPTED, CALLEE_FOLLOW_UP_OMITTED,
    DEEPEN_INCOMPLETE, DEEPEN_UNSUPPORTED)
from core.audit.report import generate_report
from core.audit.run_lock import acquire_run_lock
from core.json import load_json, save_json
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.run.metadata import tracked_run
from core.testing.audit_shutdown import isolated_audit_shutdown
from core.testing.stand_in_model import StandInModel, audit_command

NAMES = ("callee_a", "callee_b", "caller")


def _audit(tmp_path, monkeypatch, sdk_clients, skipped, tamper=None, *,
           second=None, body_lines=0, on_prompt=None, **settings):
    """Run the real pipeline; *skipped* functions get the real triage outcome.

    *second* answers the deepen review of a suspicious function. That review
    needs a function above its size floor, see *body_lines*.
    """
    target, out = tmp_path / "target", tmp_path / "out"
    target.mkdir()
    out.mkdir()
    padding = "    value += 1\n" * body_lines
    (target / "unit.py").write_text(
        f"def callee_a(value):\n{padding}    return value\n\n"
        f"def callee_b(value):\n{padding}    return value\n\n"
        "def caller(value):\n    return callee_b(callee_a(value))\n")
    checklist = {"files": [{"path": "unit.py", "items": [
        {"name": name, "kind": "function", "line_start": line, "line_end": end}
        for name, line, end in ((NAMES[0], 1, 2 + body_lines),
                                (NAMES[1], 4 + body_lines, 5 + 2 * body_lines),
                                (NAMES[2], 7 + 2 * body_lines, 8 + 2 * body_lines))]}]}
    (out / "checklist.json").write_text(json.dumps(checklist))
    (out / "context-map.json").write_text(json.dumps({"call_edges": [
        {"caller_file": "unit.py", "caller": "caller", "callee_file": "unit.py", "callee": name}
        for name in NAMES[:2]]}))
    monkeypatch.setattr(orch, "_run_mechanical_detectors", lambda *a, **k: ({}, set()))
    monkeypatch.setattr(orch, "_proactive_validate", lambda outcome, *a, **k: outcome)
    monkeypatch.setattr(capabilities, "probe_capabilities",
                        lambda *a, **k: capabilities.AuditCapabilities())
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    classify = orch.classify_all

    def classified(gaps, *args, **kwargs):
        return {key: triage.TriageResult(
                    triage.TriageBucket.SKIP if key.split(":")[1] in skipped
                    else triage.TriageBucket.INVESTIGATE, ("test",), 1000)
                for key in classify(gaps, *args, **kwargs)}

    monkeypatch.setattr(orch, "classify_all", classified)
    if tamper is not None:
        snapshot = bundles.snapshot_callee_declarations

        def before_the_re_review(checklist):
            tamper(sys._getframe(1).f_locals["result"])
            return snapshot(checklist)

        monkeypatch.setattr(bundles, "snapshot_callee_declarations", before_the_re_review)
    current, prompts = threading.local(), []
    save_json(out / "audit-run-config.json", {"target_path": str(target.resolve()),
                                              "checkpoint_io_timeout_s": 30.0})
    handle = acquire_run_lock(out, "callee participants")
    assert handle is not None and handle.held
    with ExitStack() as lifetime:
        lifetime.callback(handle.release)
        lifetime.enter_context(tracked_run(out, "audit", target=str(target.resolve())))
        bundle = sdk_clients(cap=20.0, token_cap=1000000, run_dir=out, max_calls=20)

        def observe(request):
            prompts.append((current.function, "\n".join(
                message["content"] for message in json.loads(request.content)["messages"]
                if message["role"] == "user")))
            if on_prompt is not None:
                on_prompt(current.function, prompts)

        def response(row):
            name = current.function
            payload = {"status": "clean" if name == "caller" else "suspicious",
                       "body": f"Review of {name}",
                       "hypothesis": "" if name == "caller" else f"Unresolved concern in {name}",
                       "counter_hypothesis": "", "counter_direction": "refutes_vuln",
                       "hypotheses": [], "cwe": "", "verdict_rationale": f"Review of {name}"}
            if second is not None and current.deepen:
                payload = second(payload)
            message = row["choices"][0]["message"]
            if message.get("tool_calls"):
                message["tool_calls"][0]["function"]["arguments"] = json.dumps(payload)
            else:
                message["content"] = json.dumps(payload)
            return row

        bundle.state["handler"], bundle.state["transform"] = observe, response
        rendered = make_review_fn(bundle.client, escalate_clean=False)

        def review(ctx, cfg):
            current.function, current.deepen = ctx["function"], bool(ctx.get("deepen"))
            return rendered(ctx, cfg)

        review._knowledge_observed_client_contract = True
        config = orch.OrchestratorConfig(**{**dict(
            target_path=target, out_dir=out, inventory=checklist, max_workers=1,
            batch_sloc_threshold=0, resume=False, triage=True, prefilter=False, validate=False,
            immediate_verify=False, sweep_validate_findings=False, max_refinements=0,
            deepen_suspicious=False, clean_check=False, open_discovery=False, sage_recall=False,
            iris=False, adversarial=False, propagate_constraints=True,
            joern_overrides={"enabled": False}, llm_budget_client=bundle.client), **settings})
        config._knowledge_checkpoint_requirement = "required"
        config._knowledge_checkpoint_policy = "bc63-core-v1"
        with isolated_audit_shutdown(orch):
            result = orch.run_orchestrator(config, review)
    return result, prompts


@pytest.mark.slow
def test_a_caller_without_a_review_does_not_end_the_audit(
        tmp_path, monkeypatch, sdk_clients, caplog):
    with caplog.at_level(logging.INFO):
        result, prompts = _audit(tmp_path, monkeypatch, sdk_clients, {"caller"})
    assert sorted(name for name, _ in prompts) == ["callee_a", "callee_b"]
    assert {item.function: item.status for item in result.outcomes} == {
        "callee_a": "suspicious", "callee_b": "suspicious", "caller": "clean"}
    assert "unit.py:caller (triage:classifier)" in caplog.text
    assert CALLEE_FOLLOW_UP_OMITTED in result.processing_limitations


@pytest.mark.slow
def test_a_callee_without_a_review_is_a_stated_limitation(tmp_path, monkeypatch, sdk_clients):
    _result, prompts = _audit(tmp_path, monkeypatch, sdk_clients, {"callee_b"})
    first, second = [prompt for name, prompt in prompts if name == "caller"]
    assert "Unresolved concern in callee_a" in second
    assert "callee_not_reviewed_in_this_run: 1" in second
    assert "callee_not_reviewed_in_this_run" not in first
    assert "Triage classifier determined" not in second


@pytest.mark.slow
@pytest.mark.parametrize("name", ["caller", "callee_b"])
@pytest.mark.parametrize("disguise", [False, True])
def test_a_reviewed_function_without_its_record_still_ends_the_audit(
        tmp_path, monkeypatch, sdk_clients, name, disguise):
    seen = []

    def lose_the_record(result):
        outcome, = [item for item in result.outcomes if item.function == name]
        seen.append(publication._ticket(outcome) is not None)
        publication._DERIVED.pop(id(outcome), None)
        if disguise:  # Even an outcome that now claims it was never reviewed.
            outcome.evidence_tool = "triage:classifier"
            outcome.review_input_scope = None

    with pytest.raises(SourceFoundationUnavailable, match="completion_or_publication_unavailable"):
        _audit(tmp_path, monkeypatch, sdk_clients, set(), lose_the_record)
    assert seen[0] is True


def _record(outcome):
    committed = publication.require_original_completion_or_publication(outcome)
    return publication.original_commit_payload(committed)[1]["disposition"]


@pytest.mark.slow
@pytest.mark.parametrize("workers", [1, 2])
def test_a_deepened_callee_has_a_record_and_its_caller_is_reviewed_again(
        tmp_path, monkeypatch, sdk_clients, workers):
    records = []

    def before_the_follow_up(result):
        records.append({item.function: _record(item) for item in result.outcomes})

    result, prompts = _audit(
        tmp_path, monkeypatch, sdk_clients, set(), before_the_follow_up, body_lines=30,
        deepen_suspicious=True, max_workers=workers,
        second=lambda payload: {**payload, "hypothesis": "A second concern in " + payload["body"]})
    assert len(prompts) == 7, [name for name, _ in prompts]
    assert [name for name, _ in prompts].count("callee_a") == 2
    assert [name for name, _ in prompts].count("callee_b") == 2
    # The follow-up runs before and after the deepen pass and needs both records.
    assert records[-1]["callee_a"] == records[-1]["callee_b"] == "actual-original-scalar-continuation"
    _first, second, third = [prompt for name, prompt in prompts if name == "caller"]
    assert "Unresolved concern in callee_a" in second
    assert "A second concern" in third and "A second concern" not in second
    assert CALLEE_FOLLOW_UP_INTERRUPTED not in result.processing_limitations
    assert {item.function: item.status for item in result.outcomes} == {
        "callee_a": "suspicious", "callee_b": "suspicious", "caller": "clean"}


@pytest.mark.slow
def test_a_deepen_review_that_only_says_clean_keeps_the_claim(tmp_path, monkeypatch, sdk_clients):
    records = []

    def before_the_follow_up(result):
        records.append([_record(item) for item in result.outcomes if item.function == "callee_a"])

    result, prompts = _audit(
        tmp_path, monkeypatch, sdk_clients, {"callee_b"}, before_the_follow_up, body_lines=30,
        deepen_suspicious=True,
        second=lambda payload: {**payload, "status": "clean", "hypothesis": ""})
    assert [name for name, _ in prompts].count("callee_a") == 2
    outcome, = [item for item in result.outcomes if item.function == "callee_a"]
    assert outcome.status == "suspicious"
    assert "Unresolved concern in callee_a" in outcome.hypothesis
    assert records[-1] == ["actual-original-scalar-continuation"]
    events = (tmp_path / "out" / ".audit-log.jsonl").read_text()
    assert "deepen_prior_retained" in events


@pytest.mark.slow
def test_a_failed_deepen_review_ends_only_its_follow_up(tmp_path, monkeypatch, sdk_clients):
    def fail_the_second(name, prompts):
        if name == "callee_a" and [seen for seen, _ in prompts].count(name) > 1:
            raise ConnectionError("stand-in connection lost")

    result, _prompts = _audit(
        tmp_path, monkeypatch, sdk_clients, {"callee_b"}, body_lines=30, deepen_suspicious=True,
        on_prompt=fail_the_second)
    outcome, = [item for item in result.outcomes if item.function == "callee_a"]
    assert outcome.status == "suspicious"
    report = generate_report(tmp_path / "out", processing_limitations=result.processing_limitations)
    named = str(report["completeness"]["missing"])
    assert DEEPEN_INCOMPLETE in named
    assert CALLEE_FOLLOW_UP_INTERRUPTED in named


@pytest.mark.slow
def test_a_failed_review_of_the_caller_is_named(tmp_path, monkeypatch, sdk_clients):
    def fail_the_second(name, prompts):
        if name == "caller" and [seen for seen, _ in prompts].count(name) > 1:
            raise ConnectionError("stand-in connection lost")

    result, prompts = _audit(
        tmp_path, monkeypatch, sdk_clients, {"callee_b"}, on_prompt=fail_the_second)
    assert [name for name, _ in prompts].count("caller") > 1
    outcome, = [item for item in result.outcomes if item.function == "caller"]
    assert (outcome.status, outcome.body) == ("clean", "Review of caller")
    assert CALLEE_FOLLOW_UP_INTERRUPTED in result.processing_limitations


@pytest.mark.slow
def test_a_second_review_that_cannot_be_recorded_is_named(tmp_path, monkeypatch, sdk_clients):
    journal = tmp_path / "out" / "review-journal.jsonl"

    def lock_the_journal(name, prompts):
        if name == "callee_a" and [seen for seen, _ in prompts].count(name) == 2:
            journal.chmod(0o400)

    result, prompts = _audit(
        tmp_path, monkeypatch, sdk_clients, {"callee_b"}, body_lines=30, deepen_suspicious=True,
        on_prompt=lock_the_journal)
    assert [name for name, _ in prompts].count("callee_a") == 2
    outcome, = [item for item in result.outcomes if item.function == "callee_a"]
    assert outcome.status == "suspicious"
    report = generate_report(tmp_path / "out", processing_limitations=result.processing_limitations)
    assert DEEPEN_INCOMPLETE in str(report["completeness"]["missing"])


def test_several_review_passes_name_the_missing_second_review(tmp_path, monkeypatch):
    runtime = object()
    monkeypatch.setattr("core.audit.knowledge_resume_normal.original_normal_runtime", lambda _config: runtime)
    prior = orch.ReviewOutcome(
        file="unit.py", function="f", status="suspicious", body="A concern",
        review_result={"body": "A concern"}, line=1)
    result = orch.OrchestratorResult(outcomes=[prior])
    config = orch.OrchestratorConfig(target_path=tmp_path, out_dir=tmp_path, review_passes=2)
    checklist = {"files": [{"path": "unit.py", "items": [
        {"name": "f", "kind": "function", "line_start": 1, "line_end": 90}]}]}

    def review(*_args):
        raise AssertionError("no second review may start")

    orch._deepen_suspicious(result, config, review, checklist, None, None, [], None, set(), 0.0, None,
                            knowledge_runtime=runtime)
    assert result.outcomes == [prior] and prior.status == "suspicious"
    assert reporting_annotations(prior) == {"deepen_unadjudicated": "several_models_or_passes"}
    report = generate_report(tmp_path, processing_limitations=result.processing_limitations)
    named = str(report["completeness"]["missing"])
    assert DEEPEN_UNSUPPORTED in named and DEEPEN_INCOMPLETE not in named


@pytest.mark.slow
@pytest.mark.parametrize("marker", ["journal:recall:run-1", "llm-claimed:journal:recall:run-1"])
def test_an_imported_suspicious_callee_does_not_end_the_audit(
        tmp_path, monkeypatch, sdk_clients, marker):
    """Import re-validation rewrites the recall marker; ``reused`` remains."""
    seen = []

    def import_the_callee(result):
        outcome, = [item for item in result.outcomes if item.function == "callee_b"]
        outcome.evidence_tool, outcome.reused = marker, True
        outcome.status = "suspicious"
        seen.append(outcome)

    result, _prompts = _audit(
        tmp_path, monkeypatch, sdk_clients, {"callee_b"}, import_the_callee)
    assert seen and CALLEE_FOLLOW_UP_OMITTED in result.processing_limitations


C_SOURCE = """#include <stdlib.h>
#include <string.h>

int read_value(int *p) {
    if (!p) return *p;
    return p[0];
}

int use(void) {
    int *q = malloc(4);
    *q = 3;
    return read_value(q);
}

int copy_name(char *d, const char *s, int *n) {
    int size = read_value(n);
    if (size < 0) return -1;
    memcpy(d, s, size);
    return size;
}
"""
PYTHON_SOURCE = """import subprocess


def run_command(name):
    return subprocess.check_output("ls " + name, shell=True)


def pick(kind):
    if kind == "a":
        return run_command("x")
    return run_command("y")


def two():
    return 2
"""


@pytest.mark.slow
@pytest.mark.skipif(sys.platform != "linux", reason="Linux launch protection")
@pytest.mark.parametrize("without", [(), ("tree_sitter",)], ids=["", "no-tree-sitter"])
@pytest.mark.parametrize("name, source, callee, caller", [
    ("a.c", C_SOURCE, "read_value", "copy_name"),
    ("a.py", PYTHON_SOURCE, "run_command", "pick")], ids=["c", "python"])
def test_the_real_command_reviews_a_clean_caller_again(
        tmp_path, name, source, callee, caller, without):
    """Default flags: triage, study, deepen and the callee follow-up all run."""
    tmp_path.chmod(0o700)
    target = tmp_path / "target"
    target.mkdir()
    (target / name).write_text(source)
    with StandInModel(clean={caller, "use"}, callee=callee) as model:
        done = audit_command(tmp_path, model, "run", str(target), "--out", str(tmp_path / "out"),
                             "--model", "gpt-4.1-mini", without=without)
    text = done.stdout + done.stderr
    assert done.returncode == 0, text[-4000:]
    assert "re-review failed" not in text and "continuation failed" not in text, text[-9000:]
    assert model.reviews.count(caller) >= 2, model.reviews
    report = load_json(tmp_path / "out" / "audit-report.json")
    assert report["stats"]["error"] == 0
    assert report["stats"]["suspicious"] >= 1 and report["stats"]["clean"] >= 1
    without_graph = name == "a.c" and bool(without)
    assert (CALL_GRAPH_MISSING in report["completeness"]["missing"]) is without_graph
