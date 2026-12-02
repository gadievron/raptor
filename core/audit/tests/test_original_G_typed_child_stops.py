"""UNRUN actual SDK child-owner stops; no governor/lease/client substitution."""
import inspect
import pytest
from core.audit import primary_review_input as primary
from core.audit import ordinary_primary_native as native
from core.audit import knowledge_resume_auxiliary as auxiliary
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.audit.tests.test_original_G_default_generations import refinement,clean_check
from core.audit.tests.test_ordinary_primary_durable_G import invoke_actual_processor,closed_optional_metadata as closed_optional_metadata
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.llm.budget_errors import LLMBudgetExceededError,LLMCallAdmissionRefused


@pytest.mark.parametrize('phase',['clean-check','refinement'])
@pytest.mark.parametrize('kind',[LLMBudgetExceededError,LLMCallAdmissionRefused])
def test_real_native_second_return_owner_stop_is_not_retained_or_published(
        sdk_clients,tmp_path,monkeypatch,phase,kind):
    stop=kind('controlled actual second native return owner stop')
    original=auxiliary._OriginalAuxiliaryObservation._current
    with original_native_case(sdk_clients,tmp_path,token_cap=30000) as (runtime,config,ctx,bundle):
        injected=[];receipts=[]
        previous=bundle.state['handler']
        def observe_actual_wire(request):
            previous(request)
            receipts.append(primary._active_primary.get())
        bundle.state['handler']=observe_actual_wire
        def at_second_actual_return(observer):
            frame=inspect.currentframe().f_back
            # Same maintained actual-return fault seam as A-F owner-stop
            # controls. Every PRE/admission check otherwise delegates unchanged.
            if (len(bundle.state['requests'])==2 and frame.f_code.co_name=='invoke'
                    and frame.f_code.co_filename==native.__file__):
                injected.append(observer)
                raise stop
            return original(observer)
        monkeypatch.setattr(auxiliary._OriginalAuxiliaryObservation,'_current',at_second_actual_return)
        configure=clean_check(monkeypatch) if phase=='clean-check' else refinement
        statuses=('clean','finding') if phase=='clean-check' else ('suspicious','finding')
        with pytest.raises(kind) as caught:
            invoke_actual_processor(runtime,config,bundle,statuses=statuses,configure=configure)
        assert caught.value is stop and len(injected)==1
        frames=[];trace=caught.value.__traceback__
        while trace is not None:
            frames.append(trace.tb_frame.f_code);trace=trace.tb_next
        assert at_second_actual_return.__code__ in frames
        assert len(bundle.state['requests'])==len(receipts)==2
        assert receipts[0].owner is not receipts[1].owner
        assert receipts[1].owner.generation>receipts[0].owner.generation
        assert not runtime._assessment_owners.primary_publications
        assert not list((config.out_dir/'ordinary-commits').glob('*.json'))
        assert bundle.client.reported_spend_usd>0
        assert bundle.client._attempt_reservation_store.pending()==[]
        assert bundle.client.config.max_cost_per_scan==.12
        assert bundle.client.config.max_tokens_per_scan==30000
        assert bundle.client.config.primary_model.max_tokens==16
