"""Original SC weak-callback GC must not wait for panel ownership locks."""
import gc
import threading
from weakref import ref

import pytest
# Follow the maintained application bootstrap before private generation imports.
# The original orchestrator completes both definition-enrollment directions.
from core.audit import orchestrator as orchestrator
from core.audit import original_panel_handoff as panel,ordinary_generation_transition as generations
from core.audit.llm_review import make_review_fn
from core.audit.tests.test_original_ordinary_source_producer import original_native_case,SOURCE_ONLY_REVIEW_SCHEMA
from core.audit.tests.test_original_same_model_panel_sdk import MODEL,select_before_factory
from core.audit.tests.test_ordinary_primary_durable_G import closed_optional_metadata as closed_optional_metadata
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


def _collect_with_generation_owned_and_panel_held(holder):
    finished=threading.Event()
    faults=[]
    def collect():
        try:
            with generations._LOCK:
                holder.clear()
                gc.collect()
        except BaseException as error:
            faults.append(type(error).__name__)
        finally:
            finished.set()
    thread=threading.Thread(target=collect,daemon=True)
    # Old callback blocks on panel._LOCK. Always release it before joining so
    # the negative old behavior fails boundedly rather than hanging the suite.
    with panel._LOCK:
        thread.start()
        completed_without_panel_release=finished.wait(10)
    thread.join(15)
    assert not thread.is_alive()
    assert faults==[]
    assert completed_without_panel_release


@pytest.mark.parametrize('kind',['factory','retired-runtime'])
def test_actual_original_SC_weak_gc_never_waits_for_panel_lock(sdk_clients,tmp_path,kind):
    if kind=='factory':
        bundle=sdk_clients(run_dir=tmp_path/'client',cap=.12,token_cap=65000,max_calls=8)
        factory=make_review_fn(bundle.client,schema=SOURCE_ONLY_REVIEW_SCHEMA,
            escalate_clean=False,original_review_passes=2)
        identity=id(factory)
        pointer=panel._FACTORY_SELECTIONS[identity][0]
        holder=[factory]
        del factory
        requests=bundle.state['requests']
    else:
        def retired_original():
            with original_native_case(sdk_clients,tmp_path,token_cap=65000,model_name=MODEL,
                    before_runtime_configure=select_before_factory) as (runtime,config,ctx,bundle):
                identity=id(runtime)
                pointer=panel._SC_BOOTSTRAPS[identity][0]
                holder=[runtime]
                requests=bundle.state['requests']
                # Real tracked normal close removes its own enrollment first.
                # Retaining the genuine weak pointer still lets its real GC
                # callback execute later, after this frame/context has exited.
                runtime.close('original SC runtime GC control')
            return holder,pointer,identity,requests
        holder,pointer,identity,requests=retired_original()
    assert type(pointer) is ref and pointer() is not None
    _collect_with_generation_owned_and_panel_held(holder)
    assert pointer() is None
    assert requests==[]
    # A subsequent genuine factory performs bounded safe deferred cleanup.
    # No registry is seeded or fake weak-reference event manufactured.
    fresh_client=sdk_clients(run_dir=tmp_path/'next-client',cap=.12,token_cap=65000,max_calls=8)
    fresh=make_review_fn(fresh_client.client,schema=SOURCE_ONLY_REVIEW_SCHEMA,
        escalate_clean=False,original_review_passes=2)
    actual=panel._FACTORY_SELECTIONS[id(fresh)]
    assert actual[0]() is fresh
    if kind=='factory':
        old=panel._FACTORY_SELECTIONS.get(identity)
        assert old is None or old[0] is not pointer
    else:
        old=panel._SC_BOOTSTRAPS.get(identity)
        assert old is None or old[0] is not pointer
    assert len(panel._FACTORY_WEAK_PENDING)<=8192
    assert len(panel._BOOTSTRAP_WEAK_PENDING)<=8192
    assert fresh_client.state['requests']==[]


pytestmark = pytest.mark.usefixtures("_owned_audit_key_metadata")
