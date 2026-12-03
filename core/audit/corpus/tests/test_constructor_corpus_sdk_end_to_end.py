"""UNRUN: original corpus/pipeline/orchestrator constructor publication regression."""
import pytest
import json
from types import SimpleNamespace


from core.audit.corpus import run_corpus
from core.audit.resume import load_run_config
from core.audit.run_lock import RUN_LOCK_NAME, original_process_run_lock
from core.audit.record import load_verified_audit_log
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.run.metadata import load_run_metadata
from core.run.report_identity import valid_identity

# AST/source data only. Importing this target would call the undefined setup.
SOURCE = """from typing import TypeVar
T = TypeVar("T")
setup()
class URL:
    def __init__(self, value):
        self.value = value
"""


@pytest.mark.slow
def test_constructor_source_survives_original_corpus_post_model_loop(
        tmp_path, monkeypatch, sdk_clients):
    from core.llm import transcript

    target = tmp_path / "target"
    target.mkdir()
    (target / "unit.py").write_text(SOURCE)
    out = tmp_path / "audit"
    label = SimpleNamespace(function_id="unit.py:URL.__init__",
        source=SimpleNamespace(file="unit.py", line_start=5, line_end=6))
    # Keep actual quote/admission/store/normal factory and original wrappers.
    # Only transport construction is replaced with the maintained inert SDK.
    bundle = sdk_clients(cap=2, token_cap=100000, max_calls=4,
                         retries=1, run_dir=None, prepared=False)
    monkeypatch.setattr(transcript, "build_llm_client", lambda **kwargs: bundle.client)
    body = {"hypothesis": "", "counter_hypothesis": "",
            "counter_direction": "refutes_vuln", "hypotheses": [],
            "body": "Lexical constructor source reviewed; no vulnerability asserted.",
            "cwe": "", "verdict_rationale": "No finding in the supplied body.",
            "status": "clean", "reading_list": [], "language_reference_requests": []}

    def response(response):
        message = response["choices"][0]["message"]
        if message.get("tool_calls"):
            message["tool_calls"][0]["function"]["arguments"] = json.dumps(body)
        else:
            message["content"] = json.dumps(body)
        return response

    bundle.state["transform"] = response
    budget = run_corpus.CorpusBudget(2, 60, group_cap=2)
    try:
        outcomes, bare, actual_out = run_corpus._run_audit_on_target(
            target, [label], out_dir=out, model="gpt-4o", profile="cold",
            triage=False, prefilter=False, immediate_verify=False,
            max_workers=1, static_only=True, run_budget=budget)
        assert actual_out == out
        # This is the actual corpus parser used before label scoring, not a
        # fabricated orchestrator result or private receipt completion grant.
        assert label.function_id in outcomes
        row = outcomes[label.function_id]
        assert row["status"] == "clean"
        assert "original_input_unavailable" not in json.dumps(row)
        assert "not_reviewed" not in json.dumps(row)
        assert row.get("function_qualified") == "URL.__init__"
        assert any(value.get("status") == "clean" for value in bare.values())
        meta = load_run_metadata(out)
        assert meta["status"] == "completed"
        assert meta["target_path"] == str(target.resolve())
        assert valid_identity(meta["reporting_identity"])
        saved = load_run_config(out)
        assert saved["pins"] == ["unit.py:URL.__init__"]
        assert saved["max_cost_usd"] <= 2
        assert saved["automatic_witnesses"] is False and saved["no_dynamic"] is True
        assert len(bundle.state["requests"]) == bundle.client._governed_calls == 1
        assert 0 < bundle.client.reported_spend_usd <= 2
        assert bundle.client.pending_usage_reservations == []
        store = bundle.client._attempt_reservation_store
        assert store.out_dir == out.resolve() and store.pending() == [] and not store.gap
        assert store.identity == {k: meta["reporting_identity"][k]
                                  for k in ("run_id", "pass_id", "attempt_id")}
        journal = load_verified_audit_log(out)
        admitted = [r for r in journal if r.get("stage") == "admitted"]
        reported = [r for r in journal if r.get("stage") == "reported"]
        assert len(admitted) == len(reported) == 1
        assert admitted[0]["attempt"]["attempt_id"] == reported[0]["attempt"]["attempt_id"]
    finally:
        # Existing corpus lock is process-lifetime in production; tests alone
        # release their own actual retained handle after the entire call.
        handle = original_process_run_lock(out / RUN_LOCK_NAME)
        if handle is not None:
            handle.release()
