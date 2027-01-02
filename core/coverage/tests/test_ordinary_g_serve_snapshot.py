"""UNRUN actual-G SDK/cold serve alias controls; no default enablement."""
from contextlib import contextmanager
import os
import pytest
from core.audit import ordinary_primary_publication as pub
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.audit.tests.test_ordinary_primary_durable_G import invoke_actual_processor
from core.coverage import ordinary_commit as commit, journal
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@contextmanager
def actual_row(sdk_clients,tmp_path):
    with original_native_case(sdk_clients,tmp_path, token_cap=30000) as (runtime,config,ctx,bundle):
        with pub._original_ordinary_g_candidate(config,runtime):
            invoke_actual_processor(runtime,config,bundle)
            served, = journal.load_entries(config.out_dir,fresh=True)
            with journal._load_cache_lock:
                raw, = journal._load_cache[os.path.realpath(config.out_dir)].result_entries
            assert served is not raw and served.review_claims is not raw.review_claims
            yield config,bundle,raw,commit._raw_snapshot(served)


def poison_live(row):
    row.body = 'caller-owned live mutation during artifact read'
    row.cost_usd = 0
    row.review_claims['review']['observer_mutated'] = True


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('serve', ['checked','latest','index','grade'])
def test_artifact_io_mutation_cannot_change_exact_admitted_data(
        sdk_clients,tmp_path,monkeypatch,serve):
    with actual_row(sdk_clients,tmp_path) as (config,bundle,raw,expected):
        project = tmp_path/'project'
        if serve == 'index':
            project.mkdir()
            journal.merge_into_index(project,config.out_dir)
        current = []
        if serve == 'index':
            original_parse = journal._entry_from_dict
            def observe_parse(*args,**kwargs):
                row = original_parse(*args,**kwargs)
                current.append(row)
                return row
            monkeypatch.setattr(journal,'_entry_from_dict',observe_parse)
        original_read = commit._read_artifact
        changed = []
        def after_real_artifact(*args,**kwargs):
            artifact = original_read(*args,**kwargs)
            if not changed:
                poison_live(current[-1] if serve == 'index' else raw)
                changed.append(True)
            return artifact
        monkeypatch.setattr(commit,'_read_artifact',after_real_artifact)
        if serve == 'checked':
            loaded = journal.load_entries_checked(config.out_dir)
            assert loaded.complete
            row, = loaded.entries
        elif serve == 'latest':
            row = journal.latest_entry(config.out_dir,raw.key)
        elif serve == 'index':
            row, = journal.load_index_full(project).values()
        else:
            row, = journal.latest_function_grade_collapse([raw]).values()
        assert changed == [True] and row is not raw
        assert commit._raw_snapshot(row) == expected
        if serve == 'index':
            assert row is not current[-1] and row.review_claims is not current[-1].review_claims
        else:
            assert row.review_claims is not raw.review_claims
        assert len(bundle.state['requests']) == 1 and bundle.client.reported_spend_usd > 0
        assert bundle.client._attempt_reservation_store.pending() == []


@pytest.mark.slow
def test_pending_cost_uses_original_snapshot_before_artifact_callback(
        sdk_clients,tmp_path,monkeypatch):
    with actual_row(sdk_clients,tmp_path) as (config,bundle,raw,expected):
        known = expected['cost_usd']
        assert known > 0
        original_read = commit._read_artifact
        changed = []
        def unavailable_after_original_read(*args,**kwargs):
            original_read(*args,**kwargs)
            raw.cost_usd = 0
            changed.append(True)
            return None  # Owned I/O fault; never a forged success/guard bypass.
        monkeypatch.setattr(commit,'_read_artifact',unavailable_after_original_read)
        loaded = journal.load_entries_checked(config.out_dir)
        assert changed and not loaded.complete and loaded.ordinary_pending == 1
        assert loaded.entries == [] and loaded.ordinary_pending_cost_usd == known
        assert len(bundle.state['requests']) == 1 and bundle.client.reported_spend_usd > 0
        assert bundle.client._attempt_reservation_store.pending() == []


@pytest.mark.slow
def test_consumer_mutation_never_poison_cached_serve_nested_data(sdk_clients,tmp_path):
    with actual_row(sdk_clients,tmp_path) as (config,bundle,raw,expected):
        first, = journal.load_entries(config.out_dir)
        poison_live(first)
        second, = journal.load_entries(config.out_dir)
        latest = journal.latest_entry(config.out_dir,raw.key)
        assert first is not second and second is not latest
        assert second.review_claims is not raw.review_claims
        assert second.review_claims is not latest.review_claims
        assert commit._raw_snapshot(second) == commit._raw_snapshot(latest) == expected
        assert len(bundle.state['requests']) == 1


@pytest.mark.slow
def test_grade_second_read_never_discards_exact_last_verified_clone(
        sdk_clients,tmp_path,monkeypatch):
    with actual_row(sdk_clients,tmp_path) as (config,bundle,raw,expected):
        base = commit.committed_snapshot(raw,out_dir=config.out_dir)
        assert base is not None
        returned = [base]
        original_snapshot,original_read = commit.committed_snapshot,commit._read_artifact
        def observe_snapshot(*args,**kwargs):
            row = original_snapshot(*args,**kwargs)
            if row is not None:
                returned.append(row)
            return row
        reads = []
        def after_real_artifact(*args,**kwargs):
            value = original_read(*args,**kwargs)
            poison_live(returned[-1])
            reads.append(True)
            return value
        monkeypatch.setattr(commit,'committed_snapshot',observe_snapshot)
        monkeypatch.setattr(commit,'_read_artifact',after_real_artifact)
        row, = journal.latest_function_grade_collapse([base]).values()
        assert reads == [True]  # Exactly one final admission, no bool recheck.
        assert row is returned[-1] and row is not base
        assert commit._raw_snapshot(row) == expected
        assert len(bundle.state['requests']) == 1
        assert bundle.client._attempt_reservation_store.pending() == []


@pytest.mark.slow
def test_merge_replacement_uses_same_final_clone_for_timestamp_and_payload(
        sdk_clients,tmp_path,monkeypatch):
    first,second,project = tmp_path/'first',tmp_path/'second',tmp_path/'project'
    first.mkdir(); second.mkdir(); project.mkdir()
    with actual_row(sdk_clients,first) as (a,abundle,araw,aexpected):
        with actual_row(sdk_clients,second) as (b,bbundle,braw,bexpected):
            assert braw.index_key == araw.index_key and bexpected['ts'] > aexpected['ts']
            journal.merge_into_index(project,b.out_dir)
            admitted = []
            original_result,original_read = commit._committed_snapshot_result,commit._read_artifact
            def observe_result(*args,**kwargs):
                row,cost = original_result(*args,**kwargs)
                if row is not None:
                    admitted.append(row)
                return row,cost
            changed = []
            def after_real_artifact(root,*args,**kwargs):
                value = original_read(root,*args,**kwargs)
                if root == a.out_dir and admitted and not changed:
                    admitted[-1].ts = '9999-12-31T23:59:59'
                    poison_live(admitted[-1])
                    changed.append(True)
                return value
            monkeypatch.setattr(commit,'_committed_snapshot_result',observe_result)
            monkeypatch.setattr(commit,'_read_artifact',after_real_artifact)
            journal.merge_into_index(project,a.out_dir)
            assert changed == [True]
            stored, = journal.load_index_full(project).values()
            assert stored.run_id == braw.run_id and commit._raw_snapshot(stored) == bexpected
            assert len(abundle.state['requests']) == len(bbundle.state['requests']) == 1
            assert abundle.client._attempt_reservation_store.pending() == []
            assert bbundle.client._attempt_reservation_store.pending() == []
