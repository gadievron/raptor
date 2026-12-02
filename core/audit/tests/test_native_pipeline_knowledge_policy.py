"""Native builder activation through the genuine SDK and runtime factory."""
from contextlib import contextmanager
from dataclasses import replace
import time

import pytest

from core.audit import knowledge_resume_normal as normal, orchestrator
from core.audit.knowledge_resume_runtime_hooks import original_controller
from core.audit.pipeline import AuditPipelineOpts, ReviewMode, _build_orchestrator_config
from core.audit.run_lock import acquire_run_lock
from core.audit.tests.test_original_ordinary_source_producer import (
    _reading_response, make_original_source_review,
)
from core.json import save_json
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@contextmanager
def native_builder_case(sdk_clients, tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    (target / "unit.py").write_text(
        "class foo_t:\n    pass\ndef caller():\n    return foo_t()\n")
    out = tmp_path / "run"
    bundle = sdk_clients(run_dir=out, max_calls=8)
    save_json(out / "audit-run-config.json", {"target_path": str(target.resolve())})
    opts = AuditPipelineOpts(target_path=target, out_dir=out, integer_abi="unknown",
                             study_job_call_limit=2)
    config = _build_orchestrator_config(opts, bundle.client, ["default"], ReviewMode.SECURITY)
    config.run_deadline_monotonic = time.monotonic() + 30
    handle = acquire_run_lock(out, "native-pipeline-policy")
    assert handle is not None and handle.held
    try:
        yield config, bundle
    finally:
        runtime = normal.original_normal_runtime(config)
        try:
            if runtime is not None:
                runtime.close("native pipeline policy test complete")
        finally:
            handle.release()


def test_native_builder_activates_original_ordinary_source_requests(sdk_clients, tmp_path):
    with native_builder_case(sdk_clients, tmp_path) as (config, bundle):
        assert config._knowledge_checkpoint_requirement == "required"
        # No test override: this is the normal CLI pipeline builder's selection.
        assert config._knowledge_checkpoint_policy == "bc63-core-v1"
        assert bundle.client.config.max_cost_per_scan == 0.12
        assert bundle.client.config.max_tokens_per_scan == 10000
        assert bundle.client.config.max_calls_per_scan == 8
        runtime = normal.initialize_original_normal_runtime(
            config, deadline_monotonic=config.run_deadline_monotonic)
        assert runtime is normal.original_normal_runtime(config)
        assert original_controller(runtime)._policy_domain == "bc63-core-v1"
        assert bundle.state["requests"] == []  # Bootstrap makes no model request.
        bundle.state["original_source_quote_tokens"] = []

        def observe_original_wire(request):
            row, = bundle.client._attempt_reservation_store.pending()
            assert 0 < row["reservation_tokens"] <= bundle.client.config.max_tokens_per_scan
            assert 0 <= row["reservation_usd"] <= bundle.client.config.max_cost_per_scan
            bundle.state["original_source_quote_tokens"].append(row["reservation_tokens"])

        bundle.state["handler"] = observe_original_wire
        ctx = {"file": "unit.py", "function": "caller", "line_start": 3,
               "line_end": 4, "source": "def caller():\n    return foo_t()\n", "language": "python"}
        bundle.state["transform"] = _reading_response
        review = orchestrator._knowledge_review_for_run(
            config, runtime, make_original_source_review(bundle.client))

        def actual_unit(gap):
            return review(ctx, config)

        outcome = runtime.wrap_unit(actual_unit)(
            {"file": "unit.py", "name": "caller", "line_start": 3})
        assert outcome is not None
        assert len(bundle.state["requests"]) == 1
        assert len(bundle.state["original_source_quote_tokens"]) == 1
        with runtime._lock:
            requests = tuple(value for value in runtime._requests.values()
                             if value.kind == "target_study")
        assert len(requests) == 1
        assert requests[0].subject == "foo_t"
        assert requests[0].origin.source_identity is not None
        assert bundle.client._attempt_reservation_store.pending() == []


def test_explicit_full_policy_still_refuses_before_model_dispatch(sdk_clients, tmp_path):
    with native_builder_case(sdk_clients, tmp_path) as (config, bundle):
        full = replace(config, _knowledge_checkpoint_policy="full-v1")
        with pytest.raises(ValueError, match="^resume_current_dependency_unreadable$"):
            normal.initialize_original_normal_runtime(
                full, deadline_monotonic=full.run_deadline_monotonic)
        assert normal.original_normal_runtime(full) is None
        assert bundle.state["requests"] == []
        assert bundle.client._attempt_reservation_store.pending() == []
