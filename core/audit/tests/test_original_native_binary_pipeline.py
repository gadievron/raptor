"""Unrun genuine raw-backend + original paid Mock SDK INITIAL controls.

No producer row, owner, unit, Scope, completion or G ACK is constructed. The
real compiler/import/export are prerequisites, never mocked subprocess success.
"""
from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
import shutil
import subprocess
import sys
from time import monotonic

import pytest

from core.audit import orchestrator as orch, primary_review_input as primary
from core.audit import ordinary_primary_native as native
from core.audit import ordinary_primary_publication as publication
from core.audit import knowledge_resume_normal as normal
from core.audit import knowledge_resume_journal as resume_journal
from core.audit import knowledge_resume_runtime_hooks as hooks
from core.audit.knowledge_calls import KnowledgeCallRefused
from core.audit.llm_review import make_review_fn
from core.audit.run_lock import acquire_run_lock
from core.audit.shared_state import SharedState
from core.audit.tests.test_original_ordinary_source_producer import SOURCE_ONLY_REVIEW_SCHEMA, _reading_response
from core.audit.tests.test_ordinary_primary_durable_G import closed_optional_metadata as closed_optional_metadata
from core.coverage import journal
from core.coverage.ordinary_commit import KEY, row_admitted
from core.inventory import save_checklist
from core.inventory.binary_builder import build_binary_checklist
from core.json import save_json
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@pytest.fixture(scope='module')
def owned_executable_bytes(tmp_path_factory):
    if not Path('/usr/local/bin/analyzeHeadless').is_file():
        pytest.skip('genuine original Ghidra raw-import prerequisite unavailable')
    compiler = shutil.which('cc')
    if compiler is None:
        pytest.skip('compiler for owned binary prerequisite unavailable')
    root = tmp_path_factory.mktemp('native-binary-compiler')
    source = root / 'owned.c'
    source.write_text('__attribute__((noinline)) int owned_audit_value(int n) { return n+7; }\n'
                      'int main(void) { return owned_audit_value(1); }\n')
    target = root / 'owned'
    subprocess.run([compiler,'-O0','-g','-o',str(target),str(source)],
                   check=True,capture_output=True,timeout=30)
    return target.read_bytes()


@contextmanager
def binary_case(sdk_clients,tmp_path,owned_executable_bytes,*,abi=None):
    from packages.ghidra.binary_pipeline import original_raw_binary_cache
    tmp_path.mkdir(parents=True,exist_ok=True)
    target = tmp_path / 'owned-audit.bin'
    target.write_bytes(owned_executable_bytes)
    out = tmp_path / 'run'
    # Actual backend work precedes the SDK factory and its unchanged run cap.
    # Explicit tiny-fixture backend profile; this does not diagnose prior failures.
    # Retain cache lifetime while restoring the JVM environment before SDK custody.
    with ExitStack() as cache:
        with pytest.MonkeyPatch.context() as backend_environment:
            from packages.ghidra import headless
            original_jvm_environment = headless._jvm_scoped_env
            def fixture_jvm_environment(work_path):
                return _trusted_fixture_jvm_environment(work_path, original_jvm_environment)
            backend_environment.setattr(headless, '_jvm_scoped_env', fixture_jvm_environment)
            module,read = cache.enter_context(original_raw_binary_cache(
                target,out,backend_path=Path('/usr/local/bin/analyzeHeadless'),timeout=300))
            inventory = build_binary_checklist(read.database,binary_path=target,
                                               min_size=1,include_auto_named=True)
        matches = [(entry,item) for entry in inventory['files'] for item in entry['items']
                   if item['name']=='owned_audit_value']
        assert len(matches)==1
        entry,item = matches[0]
        # Preserve the genuine builder's metadata; narrow only the scheduled item.
        checklist={**inventory,'files':[{**entry,'items':[item]}]}
        assert type(entry.get('sha256')) is str and entry['sha256']==module.sha256
        from core.audit.record import binary_item_hash, binary_source_hash
        expected_anchor=binary_item_hash(entry,item)
        assert expected_anchor is not None
        # save_checklist stamps top-level provenance before SDK/config/input custody.
        save_checklist(out,checklist)
        assert binary_source_hash(out,entry['path'],item['name'])==expected_anchor
        bundle=sdk_clients(run_dir=out,max_calls=8,token_cap=30000)
        save_json(out/'audit-run-config.json',{'target_path':str(target.resolve()),
            'binary_native_backend_path':str(Path('/usr/local/bin/analyzeHeadless').resolve())})
        from core.audit.integer_abi import select_integer_abi, resolve_integer_abi
        from core.audit.integer_abi_context import compare_integer_abi
        selected_abi = select_integer_abi(abi, target_path=target)
        config=orch.OrchestratorConfig(
            target_path=target, out_dir=out,
            integer_abi=selected_abi if resolve_integer_abi(selected_abi) is not None else None,
            integer_abi_context=compare_integer_abi(selected_abi, target_path=target))
        config.llm_budget_client=bundle.client
        config.inventory=checklist
        config._knowledge_checkpoint_requirement='required'
        config._knowledge_checkpoint_policy='bc63-core-v1'
        config.run_deadline_monotonic=monotonic()+600
        for name in ('prefilter','triage','clean_check','sage_recall','sweep_validate_findings',
                'immediate_verify','automatic_witnesses','dynamic_validation','propagate_constraints'):
            setattr(config,name,False)
        config.max_refinements=0
        config.critique_interval=0
        config.blind_first_pass=True
        handle=acquire_run_lock(out,'owned-original-binary-producer')
        assert handle is not None and handle.held
        runtime=None
        try:
            runtime=normal.initialize_original_normal_runtime(config,
                deadline_monotonic=config.run_deadline_monotonic)
            assert runtime is normal.original_normal_runtime(config)
            gap={'file':entry['path'],**item,'line_start':0,'line_end':None,'force_review':True}
            assert type(gap['address']) is int and type(gap['size']) is int and gap['size']>0
            yield runtime,config,bundle,gap,checklist,module,read
        finally:
            try:
                if runtime is not None:
                    runtime.close('owned original binary control')
            finally:
                handle.release()


def invoke(runtime,config,bundle,gap,checklist,*,returned_payload=None):
    def transform(response):
        response=_reading_response(response)
        message=response['choices'][0]['message']
        payload={'status':'clean','body':'Original binary view considered; no proof claim.',
                 'reading_list':[]}
        if returned_payload is not None:payload=returned_payload
        if message.get('tool_calls'):
            message['tool_calls'][0]['function']['arguments']=json.dumps(payload)
        else:
            message['content']=json.dumps(payload)
        return response
    bundle.state['transform']=transform
    receipts=[]
    def actual_wire(request):
        receipt=primary._active_primary.get()
        assert receipt is not None and primary.native_primary_input(receipt.context) is receipt
        assert receipt.owner.primary_input_required is True
        assert receipt.origin.source_identity is None
        assert receipt.material[2]==0
        assert 'owned_audit_value' in receipt.material[3]
        row,=bundle.client._attempt_reservation_store.pending()
        assert 0 < row['reservation_tokens'] <= 30000
        assert 0 <= row['reservation_usd'] <= .12
        body=json.loads(request.content)
        user='\n'.join(message['content'] for message in body['messages']
            if message['role']=='user' and type(message['content']) is str)
        assert 'owned_audit_value' in user
        assert 'Selected integer-layout assumptions' in user
        assert 'Conditional assumptions, not verification evidence.' in user
        receipts.append(receipt)
    bundle.state['handler']=actual_wire
    reviewer=make_review_fn(bundle.client,schema=SOURCE_ONLY_REVIEW_SCHEMA,
        system_prompt='Inspect only supplied decompiled view; return bounded JSON.',escalate_clean=False)
    result=orch.OrchestratorResult()
    outcome=runtime.wrap_unit(orch.review_one_function)(gap,SharedState(checklist=checklist),
        config,reviewer,result,start_time=monotonic(),knowledge_runtime=runtime)
    # The orchestrator flushes knowledge events to the audit log at run
    # checkpoints before archive/assessment consumers read; a single-unit
    # invoke owes the same flush or the issuance join finds no events.
    runtime.write_artifacts(config.out_dir)
    return outcome,result,receipts


def caps(bundle):
    assert bundle.client.config.max_tokens_per_scan==30000
    assert bundle.client.config.max_cost_per_scan==.12
    assert bundle.client.config.primary_model.max_tokens==16
    assert bundle.client.config.max_calls_per_scan==8


@pytest.mark.slow
@pytest.mark.parametrize('abi',['unknown',None,'lp64'],
    ids=['explicit-unknown','platform-default','explicit-lp64'])
def test_original_raw_binary_actual_sdk_whole_entry_G_ACK(
        sdk_clients,tmp_path,owned_executable_bytes,abi):
    with binary_case(sdk_clients,tmp_path,owned_executable_bytes,abi=abi) as case:
        runtime,config,bundle,gap,checklist,module,read=case
        outcome,result,receipts=invoke(runtime,config,bundle,gap,checklist)
        rows=journal.load_entries(config.out_dir,fresh=True)
        assert len(rows)==len(receipts)==len(bundle.state['requests'])==1
        abi_material=receipts[0].context['integer_abi_context']
        if abi=='unknown':
            assert abi_material['selected'] is None and abi_material['status']=='disabled'
        elif abi is None:
            assert abi_material['selected']['source']=='binary-platform'
            assert abi_material['selected']['name'].startswith('binary-')
        else:
            assert abi_material['selected']['name']=='lp64'
        row=rows[0]
        saved_origin=row.review_claims['review']['origin']
        assert type(saved_origin['binary_identity']['module_version']) is list
        assert saved_origin['binary_identity']['module_version']==list(receipts[0].origin.binary_identity.module_version)
        assert type(receipts[0].origin.binary_identity.module_version) is tuple
        assert saved_origin['binary_identity']['module_sha256']==receipts[0].origin.binary_identity.module_sha256
        descriptor=row.review_claims[KEY]
        assert descriptor['version']==3 and descriptor['binary_anchor']==row.source_hash
        assert row.file==gap['file'] and row.line_start==0
        assert row.body==outcome.body and row.review_claims==outcome.review_result['review_claims']
        assert row_admitted(row,out_dir=config.out_dir)
        completion=primary._require_completion_or_publication(outcome)
        assert completion.pending.entry.source_hash==row.source_hash
        assert completion.pending.ticket.native is not outcome
        assert publication.original_live_acknowledged(outcome,completion.pending.entry,gap)
        assert result.outcomes==[outcome] and outcome.status=='clean'
        key=(gap['file'],gap['name'],0)
        assert runtime._calls[key]==1 and hooks.original_controller(runtime).state.floor(key)['calls']>=1
        assert bundle.client.reported_spend_usd>0
        assert descriptor['new_spend_usd']==pytest.approx(bundle.client.reported_spend_usd)
        assert bundle.client._attempt_reservation_store.pending()==[]
        assert module.current() and read.current()
        caps(bundle)


@pytest.mark.slow
@pytest.mark.parametrize('mutation',['module','cache','view','abi'])
def test_binary_actual_post_WAL_drift_consumes_floor_without_wire_or_ACK(
        sdk_clients,tmp_path,owned_executable_bytes,monkeypatch,mutation):
    def run_control():
        with binary_case(sdk_clients,tmp_path,owned_executable_bytes) as case:
            runtime,config,bundle,gap,checklist,module,read=case
            key=(gap['file'],gap['name'],0)
            controller=hooks.original_controller(runtime)
            before=controller.state.floor(key)['calls']
            original=resume_journal.OriginalJournal._append
            changed=[]
            def after_real_append(self,kind,body,deadline):
                result=original(self,kind,body,deadline)
                if self is controller and kind=='consumption_reserved' and not changed:
                    receipt=primary._active_primary.get()
                    assert receipt is not None and primary.native_primary_input(receipt.context) is receipt
                    if mutation=='module':
                        config.target_path.write_bytes(config.target_path.read_bytes()+b'\0')
                    elif mutation=='cache':
                        read.path.write_text('{}')
                    elif mutation=='view':
                        receipt.context['source']+='\n/* changed after actual WAL */\n'
                    else:
                        receipt.context['integer_abi_context']['selected']={'name':'changed'}
                    changed.append(mutation)
                return result
            monkeypatch.setattr(resume_journal.OriginalJournal,'_append',after_real_append)
            _denied=None
            try:
                outcome,_result,_receipts=invoke(runtime,config,bundle,gap,checklist)
            except (KnowledgeCallRefused,ValueError) as error:
                _denied=error
            else:
                assert outcome.status=='error'
            assert changed==[mutation]
            assert bundle.state['requests']==[] and bundle.client.reported_spend_usd==0
            assert bundle.client._attempt_reservation_store.pending()==[]
            assert runtime._calls.get(key,0)==0
            assert controller.state.floor(key)['calls']>=before+1
            assert journal.load_entries(config.out_dir,fresh=True)==[]
            assert not runtime._assessment_owners.primary_publications
            caps(bundle)
    if mutation in ('module','cache'):
        with pytest.raises(ValueError,match='changed during consumer callback'):
            run_control()
    else:
        run_control()


@pytest.mark.slow
def test_binary_receipt_property_after_actual_physical_read_never_runs_getter(
        sdk_clients,tmp_path,owned_executable_bytes,monkeypatch):
    from core.audit import binary_context
    from core.audit.assessment_publication import _RUN_OWNER_LOCK
    original=binary_context._target_content_sha
    injected,getters=[],[]
    with binary_case(sdk_clients,tmp_path,owned_executable_bytes) as case:
        runtime,config,bundle,gap,checklist,module,read=case
        def after_original_measurement(*args,**kwargs):
            measured=original(*args,**kwargs)
            frame=sys._getframe(1)
            for _ in range(32):
                if frame is None:
                    break
                if frame.f_code is native.original_primary_outcome_physical_current.__code__ and not injected:
                    receipt=frame.f_locals['receipt']
                    evidence=frame.f_locals['evidence']
                    assert native._evidence_issued(evidence,receipt,frame.f_locals['outcome'])
                    source=receipt.source
                    actual_root=source.root
                    def getter(value):
                        getters.append((_RUN_OWNER_LOCK._is_owned(),runtime._lock._is_owned()))
                        return actual_root
                    monkeypatch.setattr(type(source),'root',property(getter))
                    injected.append(evidence)
                    break
                frame=frame.f_back
            return measured
        monkeypatch.setattr(binary_context,'_target_content_sha',after_original_measurement)
        try:
            outcome,_result,_receipts=invoke(runtime,config,bundle,gap,checklist)
        except (KnowledgeCallRefused,ValueError):
            outcome=None
        assert len(injected)==len(bundle.state['requests'])==1
        assert getters==[]
        assert outcome is None or outcome.status=='error'
        assert bundle.client.reported_spend_usd>0
        assert bundle.client._attempt_reservation_store.pending()==[]
        assert hooks.original_controller(runtime).state.floor((gap['file'],gap['name'],0))['calls']>=1
        assert journal.load_entries(config.out_dir,fresh=True)==[]
        caps(bundle)


@pytest.mark.slow
def test_byte_identical_cache_after_original_producer_exit_cannot_bootstrap_native(
        sdk_clients,tmp_path,owned_executable_bytes):
    with binary_case(sdk_clients,tmp_path/'producer',owned_executable_bytes) as case:
        _runtime,config,_bundle,_gap,_checklist,module,read=case
        target=config.target_path
        cache_bytes=read.path.read_bytes()
        assert module.current() and read.current()
    # No producer registry or owner is copied. Only a genuine backend's public
    # DATA bytes remain; even those matching bytes are insufficient authority.
    out=tmp_path/'copied-run'
    out.mkdir()
    (out/'re-database.json').write_bytes(cache_bytes)
    bundle=sdk_clients(run_dir=out,max_calls=8,token_cap=30000)
    save_json(out/'audit-run-config.json',{'target_path':str(target.resolve()),
            'binary_native_backend_path':str(Path('/usr/local/bin/analyzeHeadless').resolve())})
    config=orch.OrchestratorConfig(target_path=target,out_dir=out)
    config.llm_budget_client=bundle.client
    config._knowledge_checkpoint_requirement='required'
    config._knowledge_checkpoint_policy='bc63-core-v1'
    config.run_deadline_monotonic=monotonic()+120
    handle=acquire_run_lock(out,'owned-expired-binary-control')
    assert handle is not None and handle.held
    try:
        with pytest.raises(ValueError,match='original binary dependency producer unavailable'):
            normal.initialize_original_normal_runtime(config,
                deadline_monotonic=config.run_deadline_monotonic)
        assert bundle.state['requests']==[] and bundle.client.reported_spend_usd==0
        assert bundle.client._attempt_reservation_store.pending()==[]
        assert journal.load_entries(out,fresh=True)==[]
        caps(bundle)
    finally:
        handle.release()


def _trusted_fixture_jvm_environment(work_path, original):
    """Only fixed fixture resource settings after original environment filtering."""
    env = original(work_path)
    env['GHIDRA_HEADLESS_MAXMEM'] = '1G'
    env['JAVA_TOOL_OPTIONS'] = env['JAVA_TOOL_OPTIONS'] + ' -XX:ActiveProcessorCount=2'
    return env


def test_fixture_jvm_profile_keeps_original_ambient_injection_filter(tmp_path, monkeypatch):
    from packages.ghidra import headless
    original = headless._jvm_scoped_env
    monkeypatch.setenv('JAVA_TOOL_OPTIONS', '-javaagent:/owned-untrusted-ambient.jar')
    monkeypatch.setenv('GHIDRA_HEADLESS_MAXMEM', '99G')
    calls = []
    def observe_original(work_path):
        calls.append(work_path)
        return original(work_path)
    env = _trusted_fixture_jvm_environment(tmp_path, observe_original)
    assert calls == [tmp_path]
    assert headless._jvm_scoped_env is original
    assert '-javaagent:' not in env['JAVA_TOOL_OPTIONS']
    assert 'owned-untrusted-ambient' not in env['JAVA_TOOL_OPTIONS']
    assert env['JAVA_TOOL_OPTIONS'].endswith(' -XX:ActiveProcessorCount=2')
    assert f'-Duser.home={tmp_path}' in env['JAVA_TOOL_OPTIONS']
    assert f'-Djava.io.tmpdir={tmp_path / "jvm-tmp"}' in env['JAVA_TOOL_OPTIONS']
    assert env['GHIDRA_HEADLESS_MAXMEM'] == '1G'
