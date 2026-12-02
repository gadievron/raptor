"""Genuine runtime/lifecycle negative controls for DATA-only live fingerprints."""
from contextlib import contextmanager
from pathlib import Path
from time import monotonic
import json
import stat

import pytest
from core.audit import knowledge_resume_normal as normal
from core.audit.knowledge_resume_runtime_hooks import original_controller
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


def _read(runtime,config):
    return normal.current_live_normal_fingerprint_context(runtime,config,
        files=('unit.py',),deadline_monotonic=min(runtime.deadline,monotonic()+10))


def _no_attempt(bundle):
    assert bundle.state['requests']==[]
    assert bundle.client.reported_spend_usd==0
    assert bundle.client._attempt_reservation_store.pending()==[]
    assert not bundle.client._prepared_resource_reservations


@contextmanager
def _original_pair(sdk_clients,tmp_path):
    left,right=tmp_path/'left',tmp_path/'right'
    left.mkdir();right.mkdir()
    with original_native_case(sdk_clients,left) as first:
        with original_native_case(sdk_clients,right) as second:
            yield first,second
            _no_attempt(first[3]);_no_attempt(second[3])


def test_actual_retired_runtime_has_no_live_fingerprint(sdk_clients,tmp_path):
    with original_native_case(sdk_clients,tmp_path) as (runtime,config,ctx,bundle):
        runtime.close('owned explicit lifecycle retirement')
        with pytest.raises(ValueError,match='^resume_live_fingerprint_runtime_unavailable$'):
            _read(runtime,config)
        _no_attempt(bundle)


def test_wrong_actual_original_runtime_config_pair_is_not_reenrolled(sdk_clients,tmp_path):
    with _original_pair(sdk_clients,tmp_path) as (left,right):
        with pytest.raises(ValueError,match='^resume_live_fingerprint_runtime_unavailable$'):
            _read(left[0],right[1])


def test_wrong_genuine_store_lifecycle_identity_is_refused_and_restored(sdk_clients,tmp_path):
    with _original_pair(sdk_clients,tmp_path) as (left,right):
        runtime,config,ctx,bundle=left
        store=bundle.client._attempt_reservation_store
        original=store.identity
        other=right[3].client._attempt_reservation_store.identity
        assert original is not other and original!=other
        try:
            # Pure negative identity corruption, using another actual lifecycle;
            # no row, credit, owner, floor or disk ledger is fabricated/written.
            store.identity=other
            with pytest.raises(ValueError,match='^resume_live_fingerprint_accounting_unavailable$'):
                _read(runtime,config)
        finally:
            store.identity=original
        assert type(_read(runtime,config)) is dict


def test_joint_identity_replacement_during_actual_dependency_read_keeps_initial_pin(
        sdk_clients,tmp_path,monkeypatch):
    import core.source as source
    from core.atomic_fs import write_bytes_atomically
    with _original_pair(sdk_clients,tmp_path) as (left,right):
        runtime,config,ctx,bundle=left
        controller=original_controller(runtime)
        store=bundle.client._attempt_reservation_store
        metadata=config.out_dir/'.raptor-run.json'
        original_bytes=metadata.read_bytes()
        original_mode=stat.S_IMODE(metadata.stat().st_mode)
        document=json.loads(original_bytes)
        alternate=json.loads((right[1].out_dir/'.raptor-run.json').read_bytes())['reporting_identity']
        prior_store,prior_controller=store.identity,controller.identity
        other_store=right[3].client._attempt_reservation_store.identity
        other_controller_identity=original_controller(right[0]).identity
        assert prior_store!=other_store
        changed=[]
        original_open=source.open_regular_beneath
        def actual_open(root,name,mode='rb',*args,**kwargs):
            stream=original_open(root,name,mode,*args,**kwargs)
            if (not changed and stream is not None and Path(root)==config.out_dir
                    and name=='audit-run-config.json'):
                # The original bounded dependency reader has opened its real
                # file. Replace all three lifecycle views together, using a
                # distinct genuine original identity, then verify its INITIAL
                # pin wins. No budget row/counter/owner/registration is touched.
                changed.append((root,name))
                replacement={**document,'reporting_identity':alternate}
                raw=(json.dumps(replacement,sort_keys=True)+'\n').encode()
                write_bytes_atomically(metadata,raw,root=config.out_dir,
                    mode=original_mode,replace=True)
                store.identity=other_store
                controller.identity=other_controller_identity
            return stream
        monkeypatch.setattr(source,'open_regular_beneath',actual_open)
        try:
            with pytest.raises(ValueError,match='^resume_live_fingerprint_binding_changed$'):
                _read(runtime,config)
            assert changed==[(config.out_dir,'audit-run-config.json')]
        finally:
            store.identity=prior_store
            controller.identity=prior_controller
            write_bytes_atomically(metadata,original_bytes,root=config.out_dir,
                mode=original_mode,replace=True)
        assert metadata.read_bytes()==original_bytes
        assert stat.S_IMODE(metadata.stat().st_mode)==original_mode
        assert store.identity is prior_store and controller.identity is prior_controller
        assert type(_read(runtime,config)) is dict
