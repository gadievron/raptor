"""UNRUN source-only original producer controls. Scripted model is not SDK proof."""
import pytest
from core.audit.knowledge_runtime import AuditKnowledgeRuntime
from core.audit.llm_review import make_review_fn
from core.audit.orchestrator import OrchestratorConfig, StudyQueue
from core.audit import primary_review_input as primary
from core.llm.providers import StructuredResponse
from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused


def original_case(tmp_path, action=None):
    source = "def f(value):\n    return value + 1\n"
    path = tmp_path / "owned.py"
    path.write_text(source)
    config = OrchestratorConfig(target_path=tmp_path, out_dir=tmp_path / "out")
    runtime = AuditKnowledgeRuntime(tmp_path, StudyQueue(), deadline=float("inf"))
    ctx = {"file":"owned.py", "function":"f", "line_start":1,
           "line_end":2,"source":source,"language":"python"}
    calls=[]
    class OriginalScriptedClient:
        def generate_structured(self, prompt, schema, **kwargs):
            receipt=primary.native_primary_input(ctx)
            calls.append((prompt,receipt,primary._primary_delivery_complete(receipt)))
            if action is not None:
                action(path,ctx,runtime)
            return StructuredResponse(result={"status":"clean","body":"scripted observation"},
                raw="",cost=0,model="scripted")
    original=make_review_fn(OriginalScriptedClient(),escalate_clean=False)
    return path,config,runtime,ctx,calls,original


def test_real_runtime_factory_issues_original_source_before_worker(tmp_path):
    _,config,runtime,ctx,calls,original=original_case(tmp_path)
    outcome=runtime.wrap_primary_source_review(original)(ctx,config)
    assert len(calls)==1
    receipt=calls[0][1]
    assert type(receipt) is primary.PrimaryReviewInput
    owner=receipt.owner
    assert owner.registry is runtime._assessment_owners
    assert owner.registry.current[owner.occurrence] is owner
    assert runtime._primary_source_observations[owner.occurrence]==(owner,receipt,outcome)
    assert primary.native_primary_input(ctx) is None
    assert calls[0][2] is True
    assert primary._primary_delivery_complete(receipt) is False
    assert primary._primary_delivery_observation(receipt)=={
        "recorded":True,"invalidated":False,"dispatch_retired":True,"authority":False}
    assert not hasattr(outcome,"_primary_completion")
    with pytest.raises(primary.SourceFoundationUnavailable):
        primary._require_completion_or_publication(outcome)


def test_original_nohook_path_unchanged_and_no_owner_created(tmp_path):
    _,config,runtime,ctx,calls,original=original_case(tmp_path)
    runtime.wrap_review(original)(ctx,config)
    assert len(calls)==1 and calls[0][1] is None
    assert not hasattr(runtime,"_assessment_owners")


def test_changed_source_before_capture_declines_before_original_worker(tmp_path):
    path,config,runtime,ctx,calls,original=original_case(tmp_path)
    path.write_text("def other():\n    return 0\n")
    with pytest.raises(ValueError,match="original_input_unavailable"):
        runtime.wrap_primary_source_review(original)(ctx,config)
    assert calls==[]


def test_changed_source_after_dispatch_preserves_return_without_attribution(tmp_path):
    def change(path,ctx,runtime):
        path.write_text("def changed():\n    return 2\n")
    _,config,runtime,ctx,calls,original=original_case(tmp_path,change)
    outcome=runtime.wrap_primary_source_review(original)(ctx,config)
    assert len(calls)==1 and outcome is not None
    assert runtime._primary_source_observations=={}


def test_postreturn_observer_fault_preserves_original_return_once(tmp_path,monkeypatch):
    def break_after_capture(path,ctx,runtime):
        def refuse(*args):raise OSError("owned post-return observer fault")
        monkeypatch.setattr(primary.PrimaryReviewInput,"current",refuse)
    _,config,runtime,ctx,calls,original=original_case(tmp_path,break_after_capture)
    outcome=runtime.wrap_primary_source_review(original)(ctx,config)
    assert len(calls)==1 and outcome is not None
    assert runtime._primary_source_observations=={}


def test_original_worker_terminal_exact_identity_and_scope_reset(tmp_path):
    stop=KeyboardInterrupt("owned original worker stop")
    def interrupt(path,ctx,runtime):raise stop
    _,config,runtime,ctx,calls,original=original_case(tmp_path,interrupt)
    with pytest.raises(KeyboardInterrupt) as caught:
        runtime.wrap_primary_source_review(original)(ctx,config)
    assert caught.value is stop and len(calls)==1
    assert primary.native_primary_input(ctx) is None
    assert primary._selected_runtime_view() is None


def test_constructor_unavailable_never_calls_original_worker(tmp_path):
    _,config,runtime,ctx,calls,original=original_case(tmp_path)
    ctx["function"]="__init__"
    with pytest.raises(ValueError,match="original_input_unavailable"):
        runtime.wrap_primary_source_review(original)(ctx,config)
    assert calls==[]


def test_new_original_generation_retires_prior_source_receipt(tmp_path):
    _,config,runtime,ctx,calls,original=original_case(tmp_path)
    selected=runtime.wrap_primary_source_review(original)
    selected(ctx,config)
    first=calls[0][1]
    selected(ctx,config)
    second=calls[1][1]
    assert second is not first and second.owner is not first.owner
    assert second.owner.generation==first.owner.generation+1
    assert first.current(ctx) is False and second.current(ctx) is True


def test_runtime_close_invalidates_original_source_owner(tmp_path):
    _,config,runtime,ctx,calls,original=original_case(tmp_path)
    runtime.wrap_primary_source_review(original)(ctx,config)
    receipt=calls[0][1]
    runtime.close()
    assert not receipt.owner.registry.active
    assert receipt.current(ctx) is False


@pytest.mark.parametrize("kind",[LLMBudgetExceededError,LLMCallAdmissionRefused])
def test_postreturn_typed_owner_stop_propagates_without_second_worker(tmp_path,monkeypatch,kind):
    stop=kind("owned typed post-return stop")
    def break_after_capture(path,ctx,runtime):
        def refuse(*args):raise stop
        monkeypatch.setattr(primary.PrimaryReviewInput,"current",refuse)
    _,config,runtime,ctx,calls,original=original_case(tmp_path,break_after_capture)
    with pytest.raises(kind) as caught:
        runtime.wrap_primary_source_review(original)(ctx,config)
    assert caught.value is stop and len(calls)==1
    assert runtime._primary_source_observations=={}
    assert primary.native_primary_input(ctx) is None
