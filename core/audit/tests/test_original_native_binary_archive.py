"""Genuine backend/native archive DATA controls; all runtime qualification pending."""
import hashlib
import json
import stat
import sys

import pytest

from core.audit import original_binary_archive as archive
from core.audit.assessment_record import assessment_record_blocks,load_assessment_records,load_record
from core.audit import ordinary_primary_publication as publication
from core.audit.tests.test_original_native_binary_pipeline import (
    binary_case,invoke,caps,owned_executable_bytes as owned_executable_bytes)
from core.audit.tests.test_ordinary_primary_durable_G import closed_optional_metadata as closed_optional_metadata
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.coverage import journal
from core.coverage.ordinary_commit import row_admitted


@pytest.mark.slow
@pytest.mark.parametrize('tamper',[None,'copied-return-row'])
def test_original_configured_binary_archive_keeps_full_return_and_original_G_join(
        sdk_clients,tmp_path,owned_executable_bytes,tamper):
    body='Original full returned binary reasoning; conditional assumptions only. '*120
    changed=[];native_returns=[];prior=sys.getprofile()
    def observe(frame,event,value):
        if prior is not None:prior(frame,event,value)
        if event=='return' and frame.f_code is archive.archive_original_binary_return.__code__ and value is not None:
            outcome=frame.f_locals['outcome'];row=archive._RETURNS[id(outcome)]
            native_returns.append((outcome,value))
            if tamper=='copied-return-row':
                copied=tuple(list(row));assert copied is not row
                archive._RETURNS[id(outcome)]=copied;changed.append(copied)
    with binary_case(sdk_clients,tmp_path,owned_executable_bytes,abi='lp64') as case:
        runtime,config,bundle,gap,checklist,module,read=case
        sys.setprofile(observe)
        try:
            outcome,result,receipts=invoke(runtime,config,bundle,gap,checklist,
                returned_payload={'status':'clean','body':body,'reading_list':[]})
        finally:sys.setprofile(prior)
        assert len(bundle.state['requests'])==len(receipts)==len(native_returns)==1
        assert bundle.client._attempt_reservation_store.pending()==[]
        assert len(bundle.client._attempt_reservation_store.reported())==1
        assert bundle.client.reported_spend_usd>0
        assert result.outcomes==[outcome] and outcome.body==body
        completion=publication.require_original_completion_or_publication(outcome)
        row,=journal.load_entries(config.out_dir,fresh=True)
        assert row_admitted(row,out_dir=config.out_dir)
        assert publication.original_live_acknowledged(outcome,completion.pending.entry,gap)
        original,descriptor=native_returns[0]
        assert original is not outcome and completion.pending.ticket.native is original
        raw=(config.out_dir/descriptor['path']).read_bytes()
        assert hashlib.sha256(raw).hexdigest()==descriptor['sha256']
        assert stat.S_IMODE((config.out_dir/descriptor['path']).stat().st_mode)==0o600
        saved=json.loads(raw)
        assert saved['body']==body and len(saved['body'])>4000
        assert saved['authoritative'] is saved['native_sdk_attested'] is False
        assert saved['source_inputs'] is None
        facts=saved['binary_initial_inputs']
        assert facts['role']=='conditional_assumption_not_verification_evidence'
        assert facts['input_identity']['module_sha256']==receipts[0].origin.binary_identity.module_sha256
        assert facts['input_identity']['integer_abi_sha256']==receipts[0].origin.binary_identity.integer_abi_sha256
        assert facts['integer_abi_context']['selected']['name']=='lp64'
        assert saved['reported_attempt_ids']==[bundle.client._attempt_reservation_store.reported()[0]['attempt_id']]
        projection,omitted=archive.load_original_binary_archives(config.out_dir)
        assert omitted==0
        if tamper is None:
            record,=projection
            assert record['body']==body and record['selected_assessment'] is False
            assert record['history_complete'] is False and record['claims']==[]
            assert record['history_omissions']==['original-IHV-intake-unavailable-or-conflicting']
            assert load_record(config.out_dir,descriptor,row.review_claims['review'])['body']==body
            report=load_assessment_records(config.out_dir)
            assert any(record.get('body')==body for record in report['records'])
            blocks=assessment_record_blocks({'returned_reviewer_assessments':report})
            assert blocks
        else:
            assert len(changed)==1 and projection==[]
        assert module.current() and read.current()
        caps(bundle)
    # Signed DATA remains readable after genuine close; no new live authority.
    post,_=archive.load_original_binary_archives(config.out_dir)
    assert bool(post)==(tamper is None)
    assert not archive._RETURNS and not archive._COPIES


@pytest.mark.slow
def test_original_native_binary_archive_reader_refuses_bound_replacement_after_helper_return(
        sdk_clients,tmp_path,owned_executable_bytes):
    prior=sys.getprofile();original_bound=archive._BOUND;changed=[];foreign=[]
    class ForeignLayouts:
        def __iter__(self):
            foreign.append('foreign-layout-iteration')
            raise AssertionError('foreign layout executed before original binding denial')
    forged=list(original_bound);forged[5]=ForeignLayouts();forged=tuple(forged)
    def observe(frame,event,value):
        if prior is not None:prior(frame,event,value)
        if (event=='return' and frame.f_code is archive._bindings_current.__code__
                and value is True and frame.f_back is not None
                and frame.f_back.f_code is archive.archive_original_binary_return.__code__ and not changed):
            archive._BOUND=forged;changed.append(True)
    with binary_case(sdk_clients,tmp_path,owned_executable_bytes,abi='lp64') as case:
        runtime,config,bundle,gap,checklist,module,read=case
        sys.setprofile(observe)
        try:outcome,result,receipts=invoke(runtime,config,bundle,gap,checklist)
        finally:
            sys.setprofile(prior)
            archive._BOUND=original_bound
        assert changed==[True] and foreign==[]
        assert len(bundle.state['requests'])==len(receipts)==1
        assert len(bundle.client._attempt_reservation_store.reported())==1
        assert bundle.client._attempt_reservation_store.pending()==[]
        assert bundle.client.reported_spend_usd>0
        assert result.outcomes==[outcome]
        completion=publication.require_original_completion_or_publication(outcome)
        assert publication.original_live_acknowledged(outcome,completion.pending.entry,gap)
        assert archive.load_original_binary_archives(config.out_dir)==([],0)
        assert not list((config.out_dir/'review-assessments').glob('*.json'))
        assert module.current() and read.current()
        caps(bundle)
