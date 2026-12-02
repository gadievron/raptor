"""Existing original binary ABI/render/archive correspondence, runtime UNRUN."""
from copy import deepcopy
from hashlib import sha256
import json
import stat
import pytest
from core.reporting.document import ReportDocument
from core.reporting.renderers import get_renderer
from core.audit import assessment_record, original_binary_archive as archive
from core.audit import ordinary_primary_publication as publication
from core.audit import record
from core.audit.tests.test_original_native_binary_pipeline import (
    binary_case, invoke, caps, owned_executable_bytes as owned_executable_bytes)
from core.audit.tests.test_ordinary_primary_durable_G import closed_optional_metadata as closed_optional_metadata
from core.coverage import journal
from core.coverage.ordinary_commit import row_admitted
from core.json import dumps_canonical
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@pytest.mark.slow
@pytest.mark.parametrize('abi',['unknown',None,'lp64'],ids=['explicit-unknown','platform-default','explicit-lp64'])
@pytest.mark.parametrize('tamper',['none','copied-path','abi-hash','view-hash','body'])
def test_original_native_ABI_render_archive_report_joins_actual_return_only(
        sdk_clients,tmp_path,owned_executable_bytes,abi,tamper):
    body='Actual original model reasoning over the delivered binary view and declared ABI assumptions. '*80
    with binary_case(sdk_clients,tmp_path,owned_executable_bytes,abi=abi) as case:
        runtime,config,bundle,gap,checklist,module,read=case
        outcome,result,receipts=invoke(runtime,config,bundle,gap,checklist,
            returned_payload={'status':'clean','body':body,'reading_list':[]})
        assert len(receipts)==len(bundle.state['requests'])==1
        receipt=receipts[0]
        live_abi=receipt.context['integer_abi_context']
        if abi=='unknown':assert live_abi['selected'] is None and live_abi['status']=='disabled'
        elif abi is None:
            assert live_abi['selected']['source']=='binary-platform'
            assert live_abi['selected']['name'].startswith('binary-')
        else:assert live_abi['selected']['name']=='lp64'
        completion=publication.require_original_completion_or_publication(outcome)
        row,=journal.require_complete_entries(config.out_dir)
        assert row_admitted(row,out_dir=config.out_dir)
        assert publication.original_live_acknowledged(outcome,completion.pending.entry,gap)
        assert row.body==outcome.body==body and len(body)>4000
        assert result.outcomes==[outcome] and outcome.status=='clean'
        paid,=bundle.client._attempt_reservation_store.reported()
        assert bundle.client._attempt_reservation_store.pending()==[] and bundle.client.reported_spend_usd>0
        assert result.total_cost_usd==pytest.approx(bundle.client.reported_spend_usd)
        original_spend=bundle.client.reported_spend_usd
        projected,omitted=archive.load_original_binary_archives(config.out_dir)
        assert omitted==0 and len(projected)==1
        original=projected[0]
        review=row.review_claims['review']
        descriptor=deepcopy(review['assessment_record'])
        path=config.out_dir/descriptor['path']
        raw=path.read_bytes();saved=json.loads(raw)
        assert sha256(raw).hexdigest()==descriptor['sha256']
        assert stat.S_IMODE(path.stat().st_mode)==0o600
        facts=saved['binary_initial_inputs'];identity=facts['input_identity']
        assert facts['role']=='conditional_assumption_not_verification_evidence'
        assert identity['module_sha256']==module.sha256==receipt.origin.binary_identity.module_sha256
        assert identity['integer_abi_sha256']==receipt.origin.binary_identity.integer_abi_sha256
        assert identity['view_sha256']==receipt.origin.binary_identity.view_sha256
        assert saved['origin']['binary_identity']['integer_abi_sha256']==identity['integer_abi_sha256']
        assert facts['integer_abi_context']==json.loads(json.dumps(live_abi))
        assert saved['attempt_id']==receipt.owner.attempt_id and saved['reported_attempt_ids']==[paid['attempt_id']]
        assert saved['body']==body and saved['source_inputs'] is None
        assert saved['authoritative'] is saved['native_sdk_attested'] is False
        before_report=assessment_record.load_assessment_records(config.out_dir)
        assert any(item.get('artifact')==descriptor['path'] and item.get('body')==body
            for item in before_report['records'])
        if tamper!='none':
            forged=deepcopy(descriptor)
            if tamper=='copied-path':
                forged['path']='review-assessments/copied-'+paid['attempt_id']+'.json'
                copied=config.out_dir/forged['path'];copied.write_bytes(raw);copied.chmod(0o600)
                foreign_review={**review,'assessment_record':forged}
                assert assessment_record.load_record(config.out_dir,forged,foreign_review)['state']=='unavailable'
            else:
                changed=deepcopy(saved)
                if tamper=='abi-hash':changed['binary_initial_inputs']['input_identity']['integer_abi_sha256']='0'*64
                elif tamper=='view-hash':changed['binary_initial_inputs']['input_identity']['view_sha256']='0'*64
                else:changed['body']=body+' altered saved DATA'
                altered=dumps_canonical(changed).encode();path.write_bytes(altered)
                forged['sha256']=sha256(altered).hexdigest()
                assert forged['sha256']!=descriptor['sha256']
                assert assessment_record.load_record(config.out_dir,descriptor,review)['state']=='unavailable'
            # Even an actual MAC writer appending a new descriptor cannot
            # supply the original signed row's archive/body/attempt relation.
            event,=[item for item in record.load_verified_audit_log(config.out_dir)
                if item.get('action')==archive._ACTION]
            record.append_audit_log(config.out_dir,{'action':archive._ACTION,
                'archive':forged,'origin':event['origin'],'attempt_id':event['attempt_id'],
                'entry_sha256':event['entry_sha256'],'copied_from_original_native_return':True,
                'authoritative':False,'native_sdk_attested':False})
        after,omitted=archive.load_original_binary_archives(config.out_dir)
        assert omitted==0
        report=assessment_record.load_assessment_records(config.out_dir)
        archives=[item for item in report['records'] if item.get('state')=='recorded'
            and type(item.get('binary_initial_inputs')) is dict]
        if tamper in ('none','copied-path'):
            assert len(after)==1 and after[0]['artifact']==descriptor['path'] and after[0]['body']==body
            assert after[0]['binary_initial_inputs']==original['binary_initial_inputs']
            assert archives and all(item['artifact']==descriptor['path'] for item in archives)
            blocks=assessment_record.assessment_record_blocks({'returned_reviewer_assessments':report})
            assert body in get_renderer('markdown').render(
                ReportDocument('Returned assessments', 'audit', 'archive', blocks=blocks)
            ).content.decode().replace('\n', '')
        else:
            assert after==[] and archives==[]
            blocks=assessment_record.assessment_record_blocks({'returned_reviewer_assessments':report})
            assert body+' altered saved DATA' not in get_renderer('markdown').render(
                ReportDocument('Returned assessments', 'audit', 'archive', blocks=blocks)
            ).content.decode().replace('\n', '')
        # Archive DATA tampering does not rewrite original input/G/invoice or
        # manufacture a fresh model attempt. Existing currentness gates apply.
        assert module.current() and read.current()
        assert publication.require_original_completion_or_publication(outcome) is completion
        assert publication.original_live_acknowledged(outcome,completion.pending.entry,gap)
        assert row.body==outcome.body==body and bundle.client.reported_spend_usd==original_spend
        assert bundle.client._attempt_reservation_store.reported()==[paid]
        assert bundle.client._attempt_reservation_store.pending()==[]
        assert all(item['authoritative'] is item['native_sdk_attested'] is False for item in after)
        caps(bundle)
    assert not archive._RETURNS and not archive._COPIES
    final,_=archive.load_original_binary_archives(config.out_dir)
    assert bool(final)==(tamper in ('none','copied-path'))
