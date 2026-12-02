"""Pre-runtime refusal retains primary error and retires only this run's signal hook."""
from types import SimpleNamespace
from time import monotonic
import builtins
import pytest
from core.audit import orchestrator as orch
from core.testing.module_views import module_function_view


def _startup(tmp_path, *, failure=None, requirement="auto", expired=False):
    events=[]
    class PriorHook:
        def __call__(self):raise AssertionError("prior owner hook must not execute")
        def __eq__(self, other):raise AssertionError("hook retirement must use identity")
    prior=PriorHook();hooks=[prior]
    class Router:
        def __init__(self, paths):self.paths=[];self.primary=None
    def preflight(paths):
        assert len(hooks)==2 and hooks[0]is prior
        events.append("preflight")
        if failure is not None:raise failure
    def forbidden(*args, **kwargs):
        events.append("review-or-model-probe")
        raise AssertionError("startup refusal must precede review/model probe")
    def imports(name, globals=None, locals=None, fromlist=(), level=0):
        if level==1 and name=="environment":return SimpleNamespace(EnvironmentGuard=forbidden,effective_tmp_dir=lambda:tmp_path,preflight_environment=preflight)
        if level==1 and name=="codeql_dbs":return SimpleNamespace(CodeqlDbRouter=Router)
        if level==0 and name=="core.llm.concurrency":return SimpleNamespace(warm_claudecode_probe=forbidden)
        return builtins.__import__(name,globals,locals,fromlist,level)
    start=monotonic()-(1.0 if expired else 0.0)
    config=orch.OrchestratorConfig(target_path=tmp_path,out_dir=tmp_path/"out",max_seconds=.001 if expired else 60)
    config._knowledge_checkpoint_requirement=requirement
    view=module_function_view(orch,import_hook=imports,bindings={
        "time":SimpleNamespace(monotonic=lambda:start),"_apply_profile_gates":lambda config:None,
        "_reset_shutdown_state":lambda:None,"install_sigterm_grace":lambda:None,
        "_clear_file_lines_cache":lambda:None,"_sink_guard_cache":{},"_parse_wrapper_cache":{},"_line_end_cache":{},"_sigterm_flush_hooks":hooks,
    })
    def invoke():
        try:return view.run_orchestrator(config,forbidden)
        finally:
            assert len(hooks)==1 and hooks[0]is prior
            assert "review-or-model-probe"not in events
            assert config._knowledge_resume_runtime is None
    return invoke,config,events


@pytest.mark.parametrize("requirement",["auto","required"])
def test_actual_expired_checkpoint_deadline_refuses_before_runtime_and_model(tmp_path,requirement):
    invoke,config,events=_startup(tmp_path,requirement=requirement,expired=True)
    with pytest.raises(ValueError,match="^checkpoint_commit_deadline_unavailable_or_expired$"):invoke()
    assert events==["preflight"]


@pytest.mark.parametrize("error_type",[ValueError,KeyboardInterrupt])
def test_preflight_error_is_not_swallowed_and_owned_hook_is_retired(tmp_path,error_type):
    error=error_type("owned-preflight-failure");invoke,config,events=_startup(tmp_path,failure=error)
    with pytest.raises(error_type)as caught:invoke()
    assert caught.value is error and events==["preflight"]


def test_required_missing_sdk_refusal_is_unchanged_after_live_deadline(tmp_path):
    invoke,config,events=_startup(tmp_path,requirement="required")
    with pytest.raises(ValueError,match="^resume_original_sdk_required$"):invoke()
    assert events==["preflight"]


def test_ordinary_in_loop_time_budget_still_reports_max_seconds(tmp_path):
    # Existing budget rail, not a Runtime/admission substitute or checkpoint
    # fallback. Actual SDK expiry controls remain selected separately.
    config=orch.OrchestratorConfig(target_path=tmp_path,out_dir=None,max_seconds=.001)
    result=orch.OrchestratorResult()
    view=module_function_view(orch,bindings={
        'is_sigterm_requested':lambda:False,
        '_environment_stop_booked':lambda config,result:False,
        '_persist_spend_floor':lambda *args,**kwargs:None,
        '_flush_scorecard_events_incremental':lambda *args,**kwargs:None,
    })
    assert view._check_budget(config,monotonic()-1.0,result)is True
    assert result.terminated_by=="max_seconds"and result.reviewed==0
