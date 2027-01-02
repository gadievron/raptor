"""UNRUN genuine G member ACK / original Flow concurrency controls."""
import json
from time import monotonic
from threading import Event
from concurrent.futures import ThreadPoolExecutor
import pytest
from core.audit.tests.test_ordinary_primary_durable_G import closed_optional_metadata as closed_optional_metadata  # noqa: F401
from core.audit import orchestrator as orch, primary_review_input as primary
from core.audit import original_flow_members as flow
from core.audit.llm_review import make_review_fn
from core.audit.shared_state import SharedState
from core.audit.tests.test_original_ordinary_source_producer import _reading_response, SOURCE_ONLY_REVIEW_SCHEMA
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


def invoke_acknowledged_processor(runtime, config, bundle, *, status="clean", statuses=None, configure=None, prior_result=None, reviewed_outcomes=None, occurrence=None):
    config.prefilter = False
    config.triage = False
    config.clean_check = False
    config.max_refinements = 0
    config.sage_recall = False
    config.sweep_validate_findings = False
    config.immediate_verify = False
    config.automatic_witnesses = False
    config.dynamic_validation = False
    config.propagate_constraints = False
    config.critique_interval = 0
    config.blind_first_pass = True  # No optional proactive tool/provider work.
    item = {"kind": "function", "name": "caller", "line_start": 3, "line_end": 4, "sloc": 2}
    gap = {"file": "unit.py", **item, "force_review": True}
    checklist = {"files": [{"path": "unit.py", "items": [item]}]}
    if occurrence is not None:
        item = {"kind":"function","name":occurrence["function"],"line_start":occurrence["line_start"],"line_end":occurrence["line_end"],"sloc":2}
        gap = {"file":occurrence["file"],**item,"force_review":True}
        checklist = {"files":[{"path":occurrence["file"],"items":[item]}]}
    config.inventory = checklist
    schema = {**SOURCE_ONLY_REVIEW_SCHEMA, "properties": {
        **SOURCE_ONLY_REVIEW_SCHEMA["properties"],
        "status": {"type": "string", "enum": ["clean", "finding", "suspicious"]},
        "hypothesis": {"type": "string"}}}
    def transform(response):
        value = _reading_response(response)
        message = value["choices"][0]["message"] if "choices" in value else None
        selected_status = (statuses[min(len(bundle.state["requests"])-1,len(statuses)-1)]
                           if statuses is not None else status)
        payload = {"status": selected_status, "body": "Owned source-only G control.",
                   "reading_list": [], "hypothesis": "Unverified concern" if selected_status == "finding" else ""}
        if message is not None:
            if message.get("tool_calls"):
                message["tool_calls"][0]["function"]["arguments"] = json.dumps(payload)
            else:
                message["content"] = json.dumps(payload)
        else:
            for block in value["content"]:
                if block["type"]=="tool_use": block["input"]=payload
                elif block["type"]=="text": block["text"]=json.dumps(payload)
        return value
    bundle.state["transform"] = transform
    reviewer = make_review_fn(bundle.client, system_prompt="Inspect supplied source; return bounded source-test JSON.",
                              schema=schema, escalate_clean=False)
    shared = SharedState(checklist=checklist)
    if configure is not None:
        configure(config,shared,gap)
    result = prior_result if prior_result is not None else orch.OrchestratorResult()
    receipts = []
    previous = bundle.state["handler"]
    def actual_wire(request):
        if previous is not None:
            previous(request)
        receipt = primary._active_primary.get()
        assert receipt is not None and primary.native_primary_input(receipt.context) is receipt
        assert receipt.owner.primary_input_required is True
        receipts.append(receipt)
    bundle.state["handler"] = actual_wire
    actual = runtime.wrap_unit(orch.review_one_function)
    outcome = actual(gap, shared, config, reviewer, result,
        start_time=monotonic(), knowledge_runtime=runtime,reviewed_outcomes=reviewed_outcomes)
    return outcome, result, gap, receipts


@pytest.mark.slow
def test_actual_flow_member_ack_is_original_and_copy_is_not_issued(sdk_clients,tmp_path):
    from copy import copy
    from core.audit import ordinary_primary_publication as publication
    from core.audit.tests.test_original_flow_native_route import original_two_member_flow
    with original_two_member_flow(sdk_clients,tmp_path) as (runtime,config,bundle,checklist,trace,assemble,owners,quotes):
        with flow._original_flow_selection(runtime,config,bundle.client,checklist,trace,assemble) as issued:
            for member in issued.members:
                ack=member.acknowledgement
                assert publication.original_flow_member_ack_current(ack)
                assert ack.owner is member.owner and ack.owner.primary_input_required
                assert ack.committed.pending.ticket is ack.ticket
                assert ack.committed.pending.entry is ack.entry
                assert ack.ticket.failure is None
                assert not publication._original_flow_member_ack_pure(copy(ack))
        assert len(bundle.state['requests'])==2


@pytest.mark.slow
def test_source_owner_without_original_G_ack_cannot_select_flow(sdk_clients,tmp_path):
    from core.audit.tests.test_original_ordinary_source_producer import original_native_case
    from core.audit.tests.test_original_primary_admission_currentness import invoke_actual_original
    from core.audit.tests.test_original_flow_selection import selected_inputs
    with original_native_case(sdk_clients,tmp_path) as (runtime,config,ctx,bundle):
        invoke_actual_original(runtime,config,ctx,bundle)
        checklist,trace=selected_inputs(ctx)
        assert runtime._assessment_owners.current
        with pytest.raises(flow.FlowSelectionRefused,match='member_ack'):
            with flow._original_flow_selection(runtime,config,bundle.client,checklist,trace,lambda gap:ctx):
                pytest.fail('source owner was promoted into member ACK')
        assert len(bundle.state['requests'])==1


@pytest.mark.fresh_process
@pytest.mark.slow
def test_unrelated_original_unit_progresses_during_actual_flow_SDK(sdk_clients,tmp_path):
    from core.audit import ordinary_primary_publication as publication
    from core.audit.tests.test_original_flow_native_route import original_two_member_flow,_flow_response
    from core.audit.knowledge_resume_runtime_hooks import original_controller
    with original_two_member_flow(sdk_clients,tmp_path,include_unrelated=True) as (runtime,config,bundle,checklist,trace,assemble,owners,quotes):
        entered,release,progressed=Event(),Event(),Event()
        original_handler=bundle.state['handler']
        flow_issued=[]
        def block_flow(request):
            original_handler(request)
            pending=bundle.client._attempt_reservation_store.pending()
            if any(row['work_id'].startswith('flow:') for row in pending) and flow._ACTIVE_FLOW.get() is not None:
                entered.set()
                assert release.wait(30),'unrelated actual unit did not release Flow'
        bundle.state['handler']=block_flow
        before_calls={owner.occurrence:runtime._calls[owner.occurrence] for owner in owners}
        controller=original_controller(runtime)
        before_cost=bundle.client.reported_spend_usd
        def actual_flow():
            with flow._original_flow_selection(runtime,config,bundle.client,checklist,trace,assemble) as issued:
                flow_issued.append(issued)
                return flow.dispatch_original_flow(issued)
        with ThreadPoolExecutor(max_workers=1) as pool:
            future=pool.submit(actual_flow)
            try:
                assert entered.wait(30),'real Flow SDK wire was not entered'
                ctx={'file':'unit.py','function':'unrelated','line_start':7,'line_end':8,
                     'source':'def unrelated():\n    return foo_t()\n','language':'python'}
                outcome,result,gap,receipts=invoke_acknowledged_processor(runtime,config,bundle,occurrence=ctx)
                progressed.set()
                assert not future.done() and len(receipts)==1
                assert publication.require_original_completion_or_publication(outcome)
                assert all(publication.original_flow_member_ack_current(member.acknowledgement)
                           for member in flow_issued[0].members)
                assert result.reviewed==1 and result.outcomes==[outcome]
                scalar=(outcome.status,outcome.body,outcome.cost_usd,result.reviewed,result.findings,result.suspicious)
            finally:
                bundle.state['transform']=_flow_response
                bundle.state['handler']=original_handler
                release.set()
            observation=future.result(timeout=30)
        assert progressed.is_set() and len(bundle.state['requests'])==5
        assert observation.cost>0 and bundle.client.reported_spend_usd>before_cost
        assert all(runtime._calls[key]==count+1 for key,count in before_calls.items())
        assert all(controller.state.floor(key)['calls']==before_calls[key]+1 for key in before_calls)
        assert bundle.client._attempt_reservation_store.pending()==[]
        assert (outcome.status,outcome.body,outcome.cost_usd,result.reviewed,result.findings,result.suspicious)==scalar
        assert bundle.client.config.max_cost_per_scan==.12


@pytest.mark.slow
@pytest.mark.parametrize('change',['commit','entry','failure'])
def test_private_member_pin_refuses_changed_original_ACK(sdk_clients,tmp_path,change):
    from core.audit import ordinary_primary_publication as publication
    from core.audit.tests.test_original_flow_native_route import original_two_member_flow
    with original_two_member_flow(sdk_clients,tmp_path) as (runtime,config,bundle,checklist,trace,assemble,owners,quotes):
        key=owners[0].occurrence
        ack=publication.capture_original_flow_member_ack(runtime,config,key)
        if change=='commit':
            runtime._assessment_owners.primary_publications.pop(key)
        elif change=='entry':
            ack.entry.body+='changed'
        else:
            # Original C-layout material mutation is a negative control only;
            # it can never manufacture a registered failed generation.
            object.__setattr__(ack.ticket,'failure',object())
        assert not publication._original_flow_member_ack_pure(ack)
        assert len(bundle.state['requests'])==2


@pytest.mark.slow
def test_actual_member_cannot_substitute_other_original_member_ACK(sdk_clients,tmp_path):
    from core.audit.tests.test_original_flow_native_route import original_two_member_flow
    from core.audit.knowledge_calls import KnowledgeCallRefused
    with original_two_member_flow(sdk_clients,tmp_path) as (runtime,config,bundle,checklist,trace,assemble,owners,quotes):
        with flow._original_flow_selection(runtime,config,bundle.client,checklist,trace,assemble) as issued:
            first,second=issued.members
            assert first.acknowledgement is not second.acknowledgement
            assert runtime._assessment_owners.current[second.key] is second.owner
            runtime._assessment_owners.primary_publications.pop(second.key)
            object.__setattr__(second,'acknowledgement',first.acknowledgement)
            assert runtime._assessment_owners.current[second.key] is second.owner
            assert flow._issued_flow_current(runtime,issued) is None
            with pytest.raises((ValueError,KnowledgeCallRefused)):
                flow.dispatch_original_flow(issued)
        assert len(bundle.state['requests'])==2
        assert bundle.client._attempt_reservation_store.pending()==[]


@pytest.mark.slow
def test_foreign_member_occurrence_key_refused_before_owner_hash(sdk_clients,tmp_path):
    from core.audit import ordinary_primary_publication as publication
    from core.audit.tests.test_original_flow_native_route import original_two_member_flow
    with original_two_member_flow(sdk_clients,tmp_path) as (runtime,config,bundle,checklist,trace,assemble,owners,quotes):
        callbacks=[]
        class Foreign:
            def __hash__(self):
                callbacks.append('hash')
                raise AssertionError('foreign occurrence hash under owner locks')
            def __eq__(self,other):
                callbacks.append('compare')
                raise AssertionError('foreign occurrence comparison under owner locks')
        with pytest.raises(ValueError,match='occurrence_key'):
            publication.capture_original_flow_member_ack(runtime,config,('unit.py',Foreign(),3))
        assert callbacks==[] and len(bundle.state['requests'])==2
