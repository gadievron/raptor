"""UNRUN real G source/SDK/collector/writer binding and enrichment regression."""
from contextlib import contextmanager
from copy import deepcopy
import json
import sys
import stat
import pytest

from core.audit import ordinary_primary_publication as publication
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.audit.tests.test_ordinary_primary_durable_G import invoke_actual_processor,actual_row,closed_optional_metadata as closed_optional_metadata
from core.coverage import journal,journal_mac,ordinary_commit
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@contextmanager
def observe_actual_collector_fields(callback):
    original=sys.getprofile()
    code=publication.original_collector_fields.__code__
    def observe(frame,event,arg):
        if original is not None:
            original(frame,event,arg)
        if frame.f_code is code and event in ('call','return'):
            callback(frame,event,arg)
    sys.setprofile(observe)
    try:
        yield
    finally:
        sys.setprofile(original)


def qualification(config,shared,gap):
    # Real top-level declaration spelling; original collector alone enriches
    # the presentation field, while original native producer stays untouched.
    gap['qualified_name']='caller'


@pytest.mark.slow
def test_actual_G_uses_maintained_resolved_unicode_run_binding(sdk_clients,tmp_path):
    owned=tmp_path/'owned-répertoire'
    owned.mkdir()
    with original_native_case(sdk_clients,owned,token_cap=30000) as (runtime,config,ctx,bundle):
        outcome,result,gap,receipts=invoke_actual_processor(runtime,config,bundle)
        committed=publication.require_original_completion_or_publication(outcome)
        row=actual_row(config)
        binding=journal_mac.audit_log_run_binding(config.out_dir)
        assert binding==str(config.out_dir.resolve()) and binding.startswith('/')
        assert ordinary_commit.ordinary_run_binding_data(binding)
        assert committed.descriptor['run_binding']==binding
        assert ordinary_commit.descriptor(row)['run_binding']==binding
        artifact=json.loads((config.out_dir/'ordinary-commits'/f'{committed.descriptor["commit_id"]}.json').read_text())
        assert journal_mac.verify_ordinary_commit(artifact,artifact['integrity'],binding)
        assert not journal_mac.verify_ordinary_commit(artifact,artifact['integrity'],binding+'-other')
        assert ordinary_commit.row_admitted(row,out_dir=config.out_dir)
        assert bundle.client.reported_spend_usd==outcome.cost_usd
        assert len(bundle.state['requests'])==1
        assert bundle.client.config.max_cost_per_scan==.12
        assert bundle.client.config.max_tokens_per_scan==30000
        assert bundle.client._attempt_reservation_store.pending()==[]


@pytest.mark.slow
def test_signed_original_row_and_artifact_cannot_move_to_another_actual_root(sdk_clients,tmp_path):
    with original_native_case(sdk_clients,tmp_path,token_cap=30000) as (runtime,config,ctx,bundle):
        outcome,result,gap,receipts=invoke_actual_processor(runtime,config,bundle)
        row=actual_row(config)
        foreign=tmp_path/'different-run-root'
        foreign.mkdir(mode=0o700)
        foreign.chmod(0o700)
        # Exact bytes AND original file modes: a mode refusal must not mask
        # the intended path/MAC namespace refusal in this test.
        source_journal=config.out_dir/journal.JOURNAL_FILENAME
        moved_journal=foreign/journal.JOURNAL_FILENAME
        moved_journal.write_bytes(source_journal.read_bytes())
        moved_journal.chmod(stat.S_IMODE(source_journal.stat().st_mode))
        assert moved_journal.read_bytes()==source_journal.read_bytes()
        assert stat.S_IMODE(moved_journal.stat().st_mode)==stat.S_IMODE(source_journal.stat().st_mode)
        artifacts=foreign/'ordinary-commits'
        artifacts.mkdir(mode=0o700)
        artifacts.chmod(0o700)
        assert stat.S_IMODE(foreign.stat().st_mode)==0o700
        assert stat.S_IMODE(artifacts.stat().st_mode)==0o700
        copied=[]
        for source in (config.out_dir/'ordinary-commits').glob('*.json'):
            moved=artifacts/source.name
            moved.write_bytes(source.read_bytes())
            moved.chmod(stat.S_IMODE(source.stat().st_mode))
            assert moved.read_bytes()==source.read_bytes()
            assert stat.S_IMODE(moved.stat().st_mode)==stat.S_IMODE(source.stat().st_mode)==0o600
            copied.append(moved)
        assert copied
        assert not ordinary_commit.row_admitted(row,out_dir=foreign)
        loaded=journal.load_entries_checked(foreign,fresh=True)
        assert not loaded.complete and loaded.entries==[]
        assert ordinary_commit.row_admitted(row,out_dir=config.out_dir)
        assert len(bundle.state['requests'])==1


@pytest.mark.fresh_process
@pytest.mark.slow
def test_original_collector_enrichment_returns_exact_fresh_descriptor_history(sdk_clients,tmp_path):
    seen=[]
    with original_native_case(sdk_clients,tmp_path,token_cap=30000) as (runtime,config,ctx,bundle):
        before=[]
        def record(frame,event,arg):
            outcome=frame.f_locals['outcome']
            ticket=publication._ticket(outcome)
            if event=='call':
                before.append(publication._g_read(ticket,'descriptor')['processed_material'])
            else:
                assert type(arg) is dict
                value=publication._g_read(ticket,'descriptor')
                assert arg[ordinary_commit.KEY]==value
                assert arg is not outcome.review_result['review_claims']
                seen.append(value['processed_material'])
        with observe_actual_collector_fields(record):
            outcome,result,gap,receipts=invoke_actual_processor(runtime,config,bundle,configure=qualification)
        assert len(before)==len(seen)==1 and before[0]!=seen[0]
        committed=publication.require_original_completion_or_publication(outcome)
        assert committed.pending.ticket.native.function_qualified==''
        assert outcome.function_qualified=='caller'
        row=actual_row(config)
        assert row.function_qualified=='caller'
        assert ordinary_commit.descriptor(row)==committed.descriptor
        assert row.review_claims==outcome.review_result['review_claims']
        assert len(bundle.state['requests'])==1


@pytest.mark.slow
def test_stale_descriptor_after_actual_enrichment_cannot_be_written(sdk_clients,tmp_path):
    old=[];changed=[]
    with original_native_case(sdk_clients,tmp_path,token_cap=30000) as (runtime,config,ctx,bundle):
        def corrupt(frame,event,arg):
            ticket=publication._ticket(frame.f_locals['outcome'])
            if event=='call':
                old.append(deepcopy(publication._g_read(ticket,'descriptor')))
            elif not changed:
                assert type(arg) is dict
                assert old[0]['processed_material']!=arg[ordinary_commit.KEY]['processed_material']
                arg[ordinary_commit.KEY]=old[0]
                changed.append(True)
        with observe_actual_collector_fields(corrupt):
            outcome,result,gap,receipts=invoke_actual_processor(runtime,config,bundle,configure=qualification)
        assert changed==[True]
        assert outcome.status=='error' and outcome.error_class=='publication'
        assert journal.load_entries(config.out_dir,fresh=True)==[]
        assert len(bundle.state['requests'])==1 and bundle.client.reported_spend_usd>0
        assert bundle.client._attempt_reservation_store.pending()==[]


@pytest.mark.parametrize('value',['a'*64,'relative/run','/tmp/../run','/tmp//run','/tmp/run/','/tmp/\x00run'])
def test_G_binding_DATA_refuses_noncanonical_or_nonpath_identity(value):
    assert not ordinary_commit.ordinary_run_binding_data(value)
    with pytest.raises(ValueError,match='run_binding'):
        journal_mac._ordinary_commit_domain(value)


def test_G_binding_DATA_never_coerces_foreign_path():
    invoked=[]
    class Foreign:
        def __fspath__(self):
            invoked.append(True)
            raise AssertionError('foreign path coercion')
    assert not ordinary_commit.ordinary_run_binding_data(Foreign())
    assert invoked==[]


@pytest.mark.slow
@pytest.mark.parametrize('phase',['returned-history','after-original-write'])
def test_non_G_key_history_mutation_cannot_be_signed_as_actual_outcome(sdk_clients,tmp_path,phase):
    touched=[]
    with original_native_case(sdk_clients,tmp_path,token_cap=30000) as (runtime,config,ctx,bundle):
        previous=sys.getprofile()
        fields_code=publication.original_collector_fields.__code__
        write_code=journal._original_ordinary_pending_write.__code__
        def observe(frame,event,arg):
            if previous is not None:
                previous(frame,event,arg)
            if touched or event!='return':
                return
            if phase=='returned-history' and frame.f_code is fields_code:
                assert type(arg) is dict
                original=deepcopy(arg[ordinary_commit.KEY])
                arg['omissions']=list(arg['omissions'])+['changed detached returned non-G history']
                assert arg[ordinary_commit.KEY]==original
                touched.append(True)
            elif phase=='after-original-write' and frame.f_code is write_code:
                pending=frame.f_locals['snapshot']
                entry=publication._g_read(pending,'entry')
                original=deepcopy(entry.review_claims[ordinary_commit.KEY])
                assert (config.out_dir/journal.JOURNAL_FILENAME).exists()
                entry.review_claims['omissions']=list(entry.review_claims['omissions'])+['changed after actual original write']
                assert entry.review_claims[ordinary_commit.KEY]==original
                touched.append(True)
        sys.setprofile(observe)
        try:
            outcome,result,gap,receipts=invoke_actual_processor(runtime,config,bundle,configure=qualification)
        finally:
            sys.setprofile(previous)
        assert touched==[True]
        assert outcome.status=='error' and outcome.error_class=='publication'
        assert journal.load_entries(config.out_dir,fresh=True)==[]
        assert len(bundle.state['requests'])==1 and bundle.client.reported_spend_usd>0
        assert bundle.client._attempt_reservation_store.pending()==[]


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('field',['body','verdict','cost_usd'])
def test_original_constructed_entry_cannot_rebaseline_mapped_fields(sdk_clients,tmp_path,field):
    touched=[]
    with original_native_case(sdk_clients,tmp_path,token_cap=30000) as (runtime,config,ctx,bundle):
        previous=sys.getprofile()
        constructor=publication.original_collector_entry.__code__
        def observe(frame,event,arg):
            if previous is not None:
                previous(frame,event,arg)
            if not touched and event=='return' and frame.f_code is constructor and arg is not None:
                assert publication._original_collector_entry_current(frame.f_locals['outcome'],arg)
                value={'body':'changed after actual original C construction',
                       'verdict':'finding','cost_usd':1.0}[field]
                object.__setattr__(arg,field,value)
                assert not publication._original_collector_entry_current(frame.f_locals['outcome'],arg)
                touched.append(True)
        sys.setprofile(observe)
        try:
            outcome,result,gap,receipts=invoke_actual_processor(runtime,config,bundle,configure=qualification)
        finally:
            sys.setprofile(previous)
        assert touched==[True] and outcome.status=='error'
        assert outcome.error_class=='publication'
        assert journal.load_entries(config.out_dir,fresh=True)==[]
        assert len(bundle.state['requests'])==1 and bundle.client.reported_spend_usd>0
        assert bundle.client._attempt_reservation_store.pending()==[]
