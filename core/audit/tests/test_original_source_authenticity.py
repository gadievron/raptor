"""UNRUN genuine producer controls; scripted client is NOT native SDK proof."""
from contextlib import contextmanager
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import pytest
from core.audit import primary_review_input as primary
from core.audit import assessment_publication as publication
from core.audit import llm_review
from core.audit.llm_review import make_review_fn
from core.audit.tests.test_original_primary_source_foundation import original_case
from core.llm.providers import StructuredResponse


def test_original_resolve_and_source_reads_unheld_semantic_locks(tmp_path,monkeypatch):
    _,config,runtime,ctx,calls,original=original_case(tmp_path)
    selected=runtime.wrap_primary_source_review(original)
    actual=Path.resolve;seen=[]
    def resolve(path,*args,**kwargs):
        assert not publication._RUN_OWNER_LOCK._is_owned()
        assert not runtime._assessment_owners.lock._is_owned()
        assert not runtime._lock._is_owned()
        seen.append(path)
        return actual(path,*args,**kwargs)
    monkeypatch.setattr(Path,"resolve",resolve)
    selected(ctx,config)
    assert seen and len(calls)==1 and calls[0][2] is True


def test_owner_config_drift_during_actual_resolve_refuses_pure_cas(tmp_path,monkeypatch):
    _,config,runtime,ctx,_,_=original_case(tmp_path)
    origin=runtime._origin(ctx)
    owners=publication.AssessmentOwners()
    actual=Path.resolve;changed=[]
    old=config.target_path
    def resolve(path,*args,**kwargs):
        assert not publication._RUN_OWNER_LOCK._is_owned() and not owners.lock._is_owned()
        value=actual(path,*args,**kwargs)
        if path==old and not changed:
            changed.append(True);config.target_path=tmp_path/"foreign-root"
        return value
    monkeypatch.setattr(Path,"resolve",resolve)
    assert owners.begin(origin,origin.pass_id,config) is None
    assert changed and owners.current=={}


def test_actual_receipt_dataclass_copy_never_enters_dispatch(tmp_path):
    observed=[]
    def copies(path,ctx,runtime):
        receipt=primary.native_primary_input(ctx)
        copied=replace(receipt)
        assert copied is not receipt and copied.current(ctx) is False
        with pytest.raises(primary.SourceFoundationUnavailable):
            with primary.primary_input_scope(copied):
                pytest.fail("copied original receipt entered dispatch")
        observed.append(receipt)
    _,config,runtime,ctx,calls,original=original_case(tmp_path,copies)
    runtime.wrap_primary_source_review(original)(ctx,config)
    assert len(calls)==1 and observed==[calls[0][1]]


def test_handmade_matching_rows_refuse_then_actual_formatter_still_succeeds(tmp_path,monkeypatch):
    _,config,runtime,ctx,calls,original=original_case(tmp_path)
    actual=llm_review.format_context_for_prompt;rejected=[]
    def format(ctx,*args,**kwargs):
        receipt=primary.native_primary_input(ctx)
        prompt="handmade same-shaped row"
        row={"version":1,"source_material":receipt.material,
            "prompt_sha256":sha256(prompt.encode()).hexdigest(),"complete":True}
        rejected.append(primary.record_primary_delivery(receipt,ctx,prompt,
            formatting_ctx=ctx,format_material=receipt.material,rendered_rows=[row]))
        return actual(ctx,*args,**kwargs)
    monkeypatch.setattr(llm_review,"format_context_for_prompt",format)
    runtime.wrap_primary_source_review(original)(ctx,config)
    assert rejected==[False] and len(calls)==1 and calls[0][2] is True


def test_actual_formatter_event_copy_refuses_before_worker_sdk(tmp_path,monkeypatch):
    _,config,runtime,ctx,calls,original=original_case(tmp_path)
    actual=llm_review.original_primary_formatting if hasattr(llm_review,"original_primary_formatting") else primary.original_primary_formatting
    @contextmanager
    def copied_event(receipt,context):
        with actual(receipt,context) as sink:
            def clone(row):return replace(sink(row))
            yield clone
    monkeypatch.setattr(primary,"original_primary_formatting",copied_event)
    with pytest.raises(Exception,match="original_primary_source_delivery_unavailable"):
        runtime.wrap_primary_source_review(original)(ctx,config)
    assert calls==[]


def test_scope_retirement_seals_dispatch_but_retains_source_observation(tmp_path):
    _,config,runtime,ctx,calls,original=original_case(tmp_path)
    runtime.wrap_primary_source_review(original)(ctx,config)
    receipt=calls[0][1]
    assert calls[0][2] is True and receipt.current(ctx) is True
    assert receipt.deliveries.sealed is True and receipt.dispatch_current(ctx) is False
    assert primary._primary_delivery_complete(receipt) is False
    with pytest.raises(primary.SourceFoundationUnavailable):
        with primary.primary_input_scope(receipt):pytest.fail("original retired dispatch re-entered")
    assert primary._primary_delivery_observation(receipt)["recorded"] is True


def test_invalidation_event_is_not_ignored_in_live_dispatch(tmp_path):
    def invalidate(path,ctx,runtime):
        receipt=primary.native_primary_input(ctx)
        receipt.deliveries.invalidated.set()
        assert primary._primary_delivery_complete(receipt) is False
        assert receipt.dispatch_current(ctx) is False
    _,config,runtime,ctx,calls,original=original_case(tmp_path,invalidate)
    runtime.wrap_primary_source_review(original)(ctx,config)
    assert len(calls)==1
    assert primary._primary_delivery_observation(calls[0][1])["invalidated"] is True


def test_equal_material_replacement_does_not_refresh_original_baseline(tmp_path):
    observed=[]
    def mutate(path,ctx,runtime):
        receipt=primary.native_primary_input(ctx)
        observed.append(receipt)
        object.__setattr__(receipt,"material",tuple(list(receipt.material)))
        assert receipt.current(ctx) is False
    _,config,runtime,ctx,calls,original=original_case(tmp_path,mutate)
    outcome=runtime.wrap_primary_source_review(original)(ctx,config)
    assert outcome is not None and len(calls)==1
    assert runtime._primary_source_observations=={}
    assert observed[0].deliveries.sealed is True


def test_postmeasure_config_race_is_rechecked_at_final_pure_cas(tmp_path,monkeypatch):
    _,config,runtime,ctx,calls,original=original_case(tmp_path)
    actual=primary.PrimaryReviewInput.current;changed=[]
    def current(receipt,context):
        value=actual(receipt,context)
        if value and receipt.deliveries.sealed and not changed:
            changed.append(True);config._verdicts_finalized=True
        return value
    monkeypatch.setattr(primary.PrimaryReviewInput,"current",current)
    outcome=runtime.wrap_primary_source_review(original)(ctx,config)
    assert outcome is not None and len(calls)==1 and changed
    assert runtime._primary_source_observations=={}


def test_selected_outer_nested_default_has_no_inherited_capture(tmp_path):
    nested=[];outer=[]
    def inner_call(path,ctx,runtime):
        receipt=primary.native_primary_input(ctx);outer.append(receipt)
        source="def nested(value):\n    return value\n"
        (tmp_path/"nested.py").write_text(source)
        inner_ctx={"file":"nested.py","function":"nested","line_start":1,"line_end":2,
            "source":source,"language":"python"}
        class Client:
            def generate_structured(self,*args,**kwargs):
                nested.append(primary.native_primary_input(inner_ctx))
                return StructuredResponse(result={"status":"clean","body":"nested"},raw="",cost=0,model="scripted")
        runtime.wrap_review(make_review_fn(Client(),escalate_clean=False))(inner_ctx,config)
        assert primary.native_primary_input(ctx) is receipt
    _,config,runtime,ctx,calls,original=original_case(tmp_path,inner_call)
    runtime.wrap_primary_source_review(original)(ctx,config)
    assert nested==[None] and outer==[calls[0][1]] and len(calls)==1
    assert set(runtime._assessment_owners.current)=={("owned.py","f",1)}
