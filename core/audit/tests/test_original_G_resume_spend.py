"""UNRUN real G journal spend-refusal controls; no provider or source guard bypass."""
import pytest
from core.audit import resume
from core.audit import journal as audit_journal
from core.coverage import ordinary_commit as commit
from core.coverage.journal import JournalLoad,JournalIncomplete,ReviewJournalEntry
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.audit.tests.test_ordinary_primary_durable_G import invoke_actual_processor,closed_optional_metadata as closed_optional_metadata
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.llm.budget_errors import LLMBudgetExceededError,LLMCallAdmissionRefused


def _admitted_once(runtime,config,bundle):
    outcome,result,gap,receipts=invoke_actual_processor(runtime,config,bundle)
    loaded=audit_journal.load_entries_checked(config.out_dir,fresh=True)
    assert loaded.complete and len(loaded.entries)>=1
    assert all(commit.has_descriptor(row) for row in loaded.entries)
    return loaded


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('mutation',['missing_field','negative','bool','missing_role'])
def test_actual_admitted_G_mutated_before_spend_extraction_never_falls_back(
        sdk_clients,tmp_path,monkeypatch,mutation):
    with original_native_case(sdk_clients,tmp_path,token_cap=30000) as (runtime,config,ctx,bundle):
        _admitted_once(runtime,config,bundle)
        original=audit_journal.load_entries_checked;observed=[]
        def actual_load(*args,**kwargs):
            loaded=original(*args,**kwargs)
            assert loaded.complete and loaded.entries
            row=loaded.entries[0]
            data=row.review_claims[commit.KEY]
            if mutation=='missing_field':data.pop('new_spend_usd')
            elif mutation=='negative':data['new_spend_usd']=-1
            elif mutation=='bool':data['new_spend_usd']=True
            else:data['role']='foreign-role-after-verified-clone'
            assert commit.has_descriptor(row)
            observed.append(row)
            return loaded
        monkeypatch.setattr(audit_journal,'load_entries_checked',actual_load)
        before=bundle.client.reported_spend_usd
        with pytest.raises(JournalIncomplete,match='ordinary G spend descriptor unavailable'):
            resume.journal_spend_usd(config.out_dir)
        assert len(observed)==1 and len(bundle.state['requests'])==1
        assert bundle.client.reported_spend_usd==before>0
        assert bundle.client._attempt_reservation_store.pending()==[]


@pytest.mark.fresh_process
@pytest.mark.slow
def test_original_G_extractor_failure_after_valid_prefix_refuses_partial_floor(
        sdk_clients,tmp_path,monkeypatch):
    with original_native_case(sdk_clients,tmp_path,token_cap=30000) as (runtime,config,ctx,bundle):
        _admitted_once(runtime,config,bundle)
        invoke_actual_processor(runtime,config,bundle,status='finding')
        original_load=audit_journal.load_entries_checked
        original_extract=commit.descriptor
        armed=[];seen=[]
        def actual_load(*args,**kwargs):
            loaded=original_load(*args,**kwargs)
            assert loaded.complete and len(loaded.entries)>=2
            armed.append(True)
            return loaded
        def failing_extract(entry):
            if armed:
                seen.append(entry)
                if len(seen)==2:
                    raise RuntimeError('controlled original descriptor extraction failure')
            return original_extract(entry)
        monkeypatch.setattr(audit_journal,'load_entries_checked',actual_load)
        monkeypatch.setattr(commit,'descriptor',failing_extract)
        with pytest.raises(JournalIncomplete,match='ordinary G spend descriptor unavailable'):
            resume.journal_spend_usd(config.out_dir)
        assert len(seen)==2 and len(bundle.state['requests'])==2
        assert bundle.client.reported_spend_usd>0 and bundle.client._attempt_reservation_store.pending()==[]


@pytest.mark.slow
@pytest.mark.parametrize('kind',[LLMBudgetExceededError,LLMCallAdmissionRefused,KeyboardInterrupt,SystemExit])
def test_actual_G_extractor_owner_stop_preserves_exact_identity_and_traceback(
        sdk_clients,tmp_path,monkeypatch,kind):
    with original_native_case(sdk_clients,tmp_path,token_cap=30000) as (runtime,config,ctx,bundle):
        _admitted_once(runtime,config,bundle)
        original_load=audit_journal.load_entries_checked;original_extract=commit.descriptor
        armed=[];stop=kind('controlled original spend owner stop')
        def actual_load(*args,**kwargs):
            loaded=original_load(*args,**kwargs)
            assert loaded.complete
            armed.append(True)
            return loaded
        def stopped_extract(entry):
            if armed:raise stop
            return original_extract(entry)
        monkeypatch.setattr(audit_journal,'load_entries_checked',actual_load)
        monkeypatch.setattr(commit,'descriptor',stopped_extract)
        before=bundle.client.reported_spend_usd
        with pytest.raises(kind) as caught:resume.journal_spend_usd(config.out_dir)
        assert caught.value is stop
        trace=caught.value.__traceback__;frames=[]
        while trace is not None:
            frames.append(trace.tb_frame.f_code);trace=trace.tb_next
        assert stopped_extract.__code__ in frames
        assert bundle.client.reported_spend_usd==before and bundle.client._attempt_reservation_store.pending()==[]
        assert len(bundle.state['requests'])==1


def test_legacy_malformed_cost_DATA_compatibility_is_per_row_only(tmp_path,monkeypatch):
    # Deliberately legacy diagnostic DATA, never a fake SDK/result/owner/grant.
    rows=[ReviewJournalEntry(ts='2026-11-24T00:00:00Z',run_id='legacy',file='unit.py',
            function='first',verdict='clean',source_hash='legacy-hash',cost_usd='not-a-number'),
          ReviewJournalEntry(ts='2026-11-24T00:00:01Z',run_id='legacy',file='unit.py',
            function='second',verdict='clean',source_hash='legacy-hash',cost_usd=.25)]
    monkeypatch.setattr(audit_journal,'load_entries_checked',lambda *args,**kwargs:
        JournalLoad(entries=rows,complete=True))
    assert resume.journal_spend_usd(tmp_path)==.25
