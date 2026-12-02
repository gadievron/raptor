"""Deadline protocol units plus genuine SDK/bootstrap ordering; no fake Runtime."""
import builtins
import json
from types import SimpleNamespace
import pytest
from core.audit import orchestrator
from core.testing.module_views import module_function_view
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


class _Client:
    _run_deadline_protocol=1
    def __init__(self,events):self.deadlines=[];self.events=events
    def bind_run_deadline(self,deadline):
        self.deadlines.append(deadline);self.events.append(("bind",self))


def _binding_config(deadline=117.0):
    # The helper forwards an already owned clock; these pure unit cases do not
    # attempt native Runtime admission with structural client doubles.
    return SimpleNamespace(run_deadline_monotonic=deadline)


def test_declared_client_receives_exact_existing_analysis_deadline():
    events=[];client=_Client(events)
    orchestrator._bind_client_run_deadline(_binding_config(),client)
    assert client.deadlines==[117.0]and events==[("bind",client)]


def test_distinct_clients_both_receive_same_analysis_deadline():
    events=[];budget,review=_Client(events),_Client(events);config=_binding_config()
    orchestrator._bind_client_run_deadline(config,budget)
    orchestrator._bind_client_run_deadline(config,review)
    assert budget.deadlines==review.deadlines==[117.0]
    assert events==[("bind",budget),("bind",review)]


@pytest.mark.parametrize("protocol",[None,0,True,"1"],ids=["absent","zero","bool","text"])
def test_legacy_client_without_literal_protocol_is_not_bound(protocol):
    bindings=[];client=SimpleNamespace(bind_run_deadline=bindings.append)
    if protocol is not None:client._run_deadline_protocol=protocol
    orchestrator._bind_client_run_deadline(_binding_config(),client)
    assert bindings==[]


@pytest.mark.parametrize("deadline",[None,float("inf")],ids=["unset","infinite"])
def test_unlimited_existing_clock_does_not_create_an_external_deadline(deadline):
    events=[];client=_Client(events);config=_binding_config(deadline)
    orchestrator._bind_client_run_deadline(config,client)
    assert config.run_deadline_monotonic==deadline and client.deadlines==[]and events==[]


def test_declared_missing_binder_refuses():
    with pytest.raises(TypeError,match="bind_run_deadline"):
        orchestrator._bind_client_run_deadline(_binding_config(),SimpleNamespace(_run_deadline_protocol=1))


def test_declared_binder_error_keeps_identity():
    failure=RuntimeError("owned deadline binder failed")
    def fail(deadline):raise failure
    client=SimpleNamespace(_run_deadline_protocol=1,bind_run_deadline=fail)
    with pytest.raises(RuntimeError)as caught:orchestrator._bind_client_run_deadline(_binding_config(),client)
    assert caught.value is failure


@pytest.mark.slow
def test_shared_genuine_sdk_binds_exact_stamped_deadline_once_before_preparation(sdk_clients,tmp_path):
    from collections import OrderedDict
    from time import monotonic
    import sys
    from core.audit import environment,knowledge_resume_normal as normal
    from core.audit.knowledge_runtime import AuditKnowledgeRuntime
    from core.audit.run_lock import acquire_run_lock
    from core.llm.client import LLMClient
    from core.run.metadata import tracked_run
    from core.testing.audit_shutdown import isolated_audit_shutdown
    from core.testing.module_state import isolated_module_state

    target,out=tmp_path/'target',tmp_path/'run';target.mkdir()
    (target/'unit.py').write_text('def inspect_value(value):\n    return value\n')
    bundle=sdk_clients(run_dir=out,max_calls=8,token_cap=10000)
    (out/'audit-run-config.json').write_text(json.dumps({'target_path':str(target.resolve())}))
    config=orchestrator.OrchestratorConfig(target_path=target,out_dir=out,max_seconds=600,
        llm_budget_client=bundle.client,llm_client=bundle.client)
    config._knowledge_checkpoint_requirement='required';config._knowledge_checkpoint_policy='bc63-core-v1'
    events=[];owners=[];stamped=[];previous=sys.getprofile()
    class BeforePreparation(BaseException):pass
    def observer(frame,event,arg):
        if previous is not None:previous(frame,event,arg)
        if event=='return'and frame.f_code is normal.initialize_original_normal_runtime.__code__:
            # Exceptional profile returns carry None: do not replace a real
            # bootstrap error with an observer assertion.
            if arg is not None:
                assert type(arg)is AuditKnowledgeRuntime
                assert normal.original_normal_runtime(config)is arg
                owners.append(arg);events.append('original-factory-return')
        elif event=='return'and frame.f_code is LLMClient.bind_run_deadline.__code__:
            assert frame.f_locals['self']is bundle.client
            stamped.append(frame.f_locals['deadline_monotonic']);events.append('original-bind-return')
        elif event=='call'and frame.f_code is environment.EnvironmentGuard.__init__.__code__:
            caller=frame.f_back
            assert caller.f_code is orchestrator.run_orchestrator.__code__
            assert config.run_deadline_monotonic==caller.f_locals['start_time']+600
            assert frame.f_locals['deadline_monotonic']==config.run_deadline_monotonic
            assert owners and normal.original_normal_runtime(config)is owners[0]
            events.append('before-preparation-guard');raise BeforePreparation()
    def no_review(*args,**kwargs):raise AssertionError('preparation sentinel must precede review')
    lock=acquire_run_lock(out,'actual SDK deadline ordering control');assert lock and lock.held
    try:
        with tracked_run(out,'audit',target=str(target.resolve())):
            with isolated_audit_shutdown(orchestrator),isolated_module_state(orchestrator,{
                '_sink_guard_cache':{},'_parse_wrapper_cache':{},'_line_end_cache':{},
                '_file_lines_cache':OrderedDict(),'_file_lines_cache_bytes':0,
                '_sigterm_flush_hooks':[],
            },lock=orchestrator._file_lines_cache_lock):
                before=monotonic()
                try:
                    sys.setprofile(observer)
                    with pytest.raises(BeforePreparation):orchestrator.run_orchestrator(config,no_review)
                finally:sys.setprofile(previous)
                after=monotonic()
    finally:lock.release()
    assert before+600<=config.run_deadline_monotonic<=after+600
    assert stamped==[config.run_deadline_monotonic]
    assert events==['original-factory-return','original-bind-return','before-preparation-guard']
    runtime,=owners;assert runtime._closed
    store=bundle.client._attempt_reservation_store
    assert store.pending()==[]and store.reported()==[]and bundle.state['requests']==[]


@pytest.mark.parametrize("fresh", [False, True], ids=["shared", "fresh-fallback"])
def test_run_client_accessor_binds_before_observer(tmp_path, fresh):
    events = []
    client = _Client(events)
    config = orchestrator.OrchestratorConfig(
        target_path=tmp_path, out_dir=None, models=["owned-model"],
        llm_budget_client=None if fresh else client, run_deadline_monotonic=117.0,
    )
    marker, builds = object(), []

    def build(**kwargs):
        builds.append(kwargs)
        return client

    def observed(actual, *, purpose):
        assert actual is client and actual.deadlines == [117.0]
        assert purpose == "auxiliary"
        events.append(("observe", actual))
        return marker

    def imports(name, globals=None, locals=None, fromlist=(), level=0):
        if level == 1 and name == "knowledge_calls":
            return SimpleNamespace(observed_client=observed)
        if level == 0 and name == "core.llm.transcript":
            return SimpleNamespace(build_llm_client=build)
        return builtins.__import__(name, globals, locals, fromlist, level)

    view = module_function_view(orchestrator, import_hook=imports)
    assert view._run_llm_client(config) is marker
    assert events == [("bind", client), ("observe", client)]
    assert builds == ([{"pinned_model": "owned-model"}] if fresh else [])


def test_legacy_structural_config_without_deadline_remains_valid():
    client = object()
    config = SimpleNamespace(llm_budget_client=client)

    def imports(name, globals=None, locals=None, fromlist=(), level=0):
        if level == 1 and name == "knowledge_calls":
            return SimpleNamespace(observed_client=lambda actual, **kwargs: actual)
        return builtins.__import__(name, globals, locals, fromlist, level)

    view = module_function_view(orchestrator, import_hook=imports)
    assert view._run_llm_client(config) is client
