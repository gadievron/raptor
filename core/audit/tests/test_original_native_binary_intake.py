"""Actual existing model→IHV revision provenance, never checker evidence."""
from copy import copy, deepcopy
import sys
import pytest
from core.reporting.document import ReportDocument
from core.reporting.renderers import get_renderer
from core.audit import orchestrator as orch, original_binary_archive as archive
from core.audit import ordinary_primary_publication as publication
from core.audit import review_claims, assessment_record, record
from core.audit.tests import test_original_native_binary_pipeline as original
from core.audit.tests.test_original_native_binary_pipeline import owned_executable_bytes as owned_executable_bytes, caps
from core.audit.tests.test_ordinary_primary_durable_G import closed_optional_metadata as closed_optional_metadata
from core.coverage import journal
from core.coverage.ordinary_commit import row_admitted
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@pytest.mark.slow
@pytest.mark.parametrize('fault',['healthy','absent','conflicting','copied','changed','write-buffer-cleared','write-buffer-changed','clone-return-changed'])
def test_original_native_binary_IHV_intake_keeps_original_claim_identity_and_full_body(
        sdk_clients,tmp_path,owned_executable_bytes,monkeypatch,fault):
    body='Original binary reasoning with an unverified contextual premise. '*100
    hypothesis='The described entry depends on an unestablished contextual convention.'
    monkeypatch.setattr(original,'SOURCE_ONLY_REVIEW_SCHEMA',{
        **original.SOURCE_ONLY_REVIEW_SCHEMA,'properties':{
            **original.SOURCE_ONLY_REVIEW_SCHEMA['properties'],
            'status':{'type':'string','enum':['suspicious']},'hypothesis':{'type':'string'}}})
    emitted=[];changed=[];links=[];previous=sys.getprofile()
    def observe(frame,event,value):
        if previous is not None:previous(frame,event,value)
        if event!='return':return
        if frame.f_code is archive.record_original_binary_claim_revision.__code__:
            revision=frame.f_locals['revision']
            emitted.append((id(revision),revision.reference(),revision.hypothesis))
        if (fault=='clone-return-changed' and not changed
                and frame.f_code is publication._g_clone_data.__code__
                and frame.f_back is not None
                and frame.f_back.f_code is archive.record_original_binary_archive_intake.__code__
                and type(value) is dict and value.get('mechanism')==hypothesis):
            # Mutate only the actual returned DATA clone. Original revision,
            # model material and constructor receipt remain unchanged.
            value['mechanism']+=' changed at actual clone return'
            changed.append(fault)
        if (fault.startswith('write-buffer-') and not changed
                and frame.f_code is publication._material_values.__code__
                and frame.f_back is not None
                and frame.f_back.f_code is archive.record_original_binary_archive_intake.__code__
                and 'original_write_pin' in frame.f_back.f_locals):
            actual_claims=frame.f_back.f_locals['claims']
            assert len(actual_claims)==1
            if fault=='write-buffer-cleared':actual_claims.clear()
            else:actual_claims[0]['reference']['revision_id']='f'*32
            changed.append(fault)
        if frame.f_code is review_claims.record_intake.__code__ and fault in ('copied','changed') and not changed:
            producer=frame.f_back
            assert producer.f_code is orch._verify_hypotheses_immediate.__code__
            revisions=producer.f_locals['revisions']
            assert len(revisions)==1 and id(revisions[0])==emitted[0][0]
            if fault=='copied':
                replacement=copy(revisions[0])
                assert replacement is not revisions[0] and replacement.reference()==revisions[0].reference()
                assert replacement.hypothesis==revisions[0].hypothesis
                revisions[0]=replacement
            else:object.__setattr__(revisions[0],'_hypothesis',{'mechanism':hypothesis+' changed'})
            changed.append(fault)
        if (frame.f_code is assessment_record.link_assessment_intake.__code__
                and frame.f_back is not None and frame.f_back.f_code is orch._verify_hypotheses_immediate.__code__):
            links.append(True)
            if fault=='conflicting' and not changed:
                out=frame.f_locals['out_dir']
                actual=[row for row in record.load_verified_audit_log(out) if row.get('action')=='returned_assessment_intake']
                assert len(actual)==1 and len(actual[0]['claims'])==1
                conflicting=deepcopy(actual[0]['claims'])
                conflicting[0]['hypothesis']['mechanism']+=' conflicting signed DATA'
                # Actual signed writer with the real IDs; deliberately conflicting
                # DATA must quarantine, never stand in for an original producer.
                record.append_audit_log(out,{'action':'returned_assessment_intake',
                    'review_pass_id':actual[0]['review_pass_id'],'attempt_id':actual[0]['attempt_id'],
                    'assessment_record':actual[0]['assessment_record'],'claims':conflicting})
                changed.append(fault)
    with original.binary_case(sdk_clients,tmp_path,owned_executable_bytes,abi='lp64') as case:
        runtime,config,bundle,gap,checklist,module,read=case
        config.immediate_verify=fault!='absent'
        assert config.llm_client is None  # Supported no-routing configuration.
        sys.setprofile(observe)
        try:
            outcome,result,receipts=original.invoke(runtime,config,bundle,gap,checklist,
                returned_payload={'status':'suspicious','body':body,'hypothesis':hypothesis,'reading_list':[]})
        finally:sys.setprofile(previous)
        assert len(bundle.state['requests'])==len(receipts)==1
        paid,=bundle.client._attempt_reservation_store.reported()
        assert bundle.client._attempt_reservation_store.pending()==[] and bundle.client.reported_spend_usd>0
        assert result.total_cost_usd==pytest.approx(bundle.client.reported_spend_usd)
        completion=publication.require_original_completion_or_publication(outcome)
        row,=journal.require_complete_entries(config.out_dir)
        assert row_admitted(row,out_dir=config.out_dir)
        assert publication.original_live_acknowledged(outcome,completion.pending.entry,gap)
        assert row.body==outcome.body==body and len(body)>4000
        saved,omitted=archive.load_original_binary_archives(config.out_dir)
        assert omitted==0 and len(saved)==1
        item=saved[0];facts=item['binary_initial_inputs']
        assert item['body']==body and item['authoritative'] is item['native_sdk_attested'] is False
        assert item['source_inputs'] is None and item['attempt_id']==receipts[0].owner.attempt_id
        assert item['reported_attempt_ids']==[paid['attempt_id']]
        assert facts['input_identity']['module_sha256']==receipts[0].origin.binary_identity.module_sha256
        assert facts['input_identity']['integer_abi_sha256']==receipts[0].origin.binary_identity.integer_abi_sha256
        assert facts['integer_abi_context']['selected']['name']=='lp64'
        if fault=='healthy':
            assert len(emitted)==len(links)==1 and changed==[]
            assert item['original_intake_observed'] is item['intake_correspondence_complete'] is True
            assert item['intake_provenance']=='original-IHV-model-claim-intake'
            assert item['claims']==[{'reference':emitted[0][1],'hypothesis':emitted[0][2]}]
            assert item['returned_candidates']==[emitted[0][2]]
            assert item['history_complete'] is False and 'review-source-unavailable' in item['history_omissions']
            report=assessment_record.load_assessment_records(config.out_dir)
            assert any(row.get('body')==body and row.get('claims')==item['claims'] for row in report['records'])
            blocks=assessment_record.assessment_record_blocks({'returned_reviewer_assessments':report})
            assert body in get_renderer('markdown').render(
                ReportDocument('Returned assessments', 'audit', 'archive', blocks=blocks)
            ).content.decode().replace('\n', '')
        else:
            assert item['original_intake_observed'] is item['intake_correspondence_complete'] is False
            assert item['intake_provenance'] is None and item['claims']==[]
            assert item['history_omissions']==['original-IHV-intake-unavailable-or-conflicting']
            if fault=='absent':assert emitted==links==changed==[]
            else:assert len(emitted)==len(links)==1 and changed==[fault]
        assert module.current() and read.current()
        caps(bundle)
    assert not archive._RETURNS and not archive._COPIES
    persisted,_=archive.load_original_binary_archives(config.out_dir)
    assert len(persisted)==1 and persisted[0]['original_intake_observed'] is (fault=='healthy')
