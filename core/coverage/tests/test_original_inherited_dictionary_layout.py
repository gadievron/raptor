"""Original inherited DATA storage, no source/native completion authority."""
from dataclasses import fields
from types import GetSetDescriptorType
import pytest
from core.coverage.ordinary_commit import (
    _capture_g_layout, _check_g_layout, _read_g_fields, _construct_g_record, _ABSENT)
from core.audit.binary_review_scope import BinaryKnowledgeOrigin, BinaryInputIdentity
from core.audit.knowledge_requests import KnowledgeOrigin


def test_actual_binary_origin_uses_original_declaring_dictionary():
    identity=BinaryInputIdentity(module_sha256='a'*64,module_version=(1,2,3,4,5),
        address=16,size=4,representation='decompilation',view_sha256='b'*64)
    value=BinaryKnowledgeOrigin(pass_id='original-layout-data-only',file='binary:module',
        function='entry',line_start=0,line_end=0,source_identity=None,binary_identity=identity)
    names=tuple(field.name for field in fields(BinaryKnowledgeOrigin))
    layout=_capture_g_layout(BinaryKnowledgeOrigin,names)
    assert len(layout)==6 and layout[0] is BinaryKnowledgeOrigin
    assert layout[3] is vars(KnowledgeOrigin)['__dict__']
    assert type(layout[3]) is GetSetDescriptorType and layout[3].__objclass__ is KnowledgeOrigin
    assert layout[2] is BinaryKnowledgeOrigin.__mro__
    assert (BinaryKnowledgeOrigin,'__dict__',_ABSENT) in layout[5]
    assert (KnowledgeOrigin,'__dict__',layout[3]) in layout[5]
    _check_g_layout(layout)
    actual=_read_g_fields(value,layout)
    assert actual['binary_identity'] is identity and actual['source_identity'] is None
    assert actual['file']=='binary:module' and actual['line_start']==0
    # This class/data construction issues no original pipeline receipt or G.


def test_original_inherited_dictionary_C_read_and_private_DATA_construction():
    class Owner:pass
    class Derived(Owner):pass
    layout=_capture_g_layout(Derived,('value',))
    original=Derived();original.value=9
    assert _read_g_fields(original,layout)=={'value':9}
    created=_construct_g_record(layout,{'value':11})
    assert type(created) is Derived and _read_g_fields(created,layout)=={'value':11}
    assert layout[3] is vars(Owner)['__dict__'] and '__dict__' not in vars(Derived)


@pytest.mark.parametrize('changed',['child-hook','owner-hook','MRO','foreign-descriptor','foreign-object'])
def test_inherited_layout_refuses_shadow_or_wrong_owner_before_callback(changed):
    callbacks=[]
    class Owner:pass
    class Derived(Owner):pass
    class OtherOwner:pass
    value=Derived();value.value=7
    layout=_capture_g_layout(Derived,('value',))
    def foreign(self,name):
        callbacks.append(name)
        raise AssertionError('foreign instance hook executed')
    restore=None
    try:
        if changed in ('child-hook','owner-hook'):
            selected=Derived if changed=='child-hook' else Owner
            selected.__getattribute__=foreign
            restore=lambda:delattr(selected,'__getattribute__')
        elif changed=='MRO':
            Derived.__bases__=(OtherOwner,)
            restore=lambda:setattr(Derived,'__bases__',(Owner,))
        else:
            changed_layout=list(layout)
            changed_layout[3]=vars(OtherOwner)['__dict__'] if changed=='foreign-descriptor' else property(foreign)
            layout=tuple(changed_layout)
        with pytest.raises(ValueError,match='ordinary_G_original_layout_changed'):
            _check_g_layout(layout)
        with pytest.raises(ValueError,match='ordinary_G_original_layout_changed'):
            _read_g_fields(value,layout)
        with pytest.raises(ValueError,match='ordinary_G_original_layout_changed'):
            _construct_g_record(layout,{'value':8})
        assert callbacks==[]
    finally:
        if restore is not None:restore()


def test_capture_rejects_foreign_dictionary_shadow_without_getter():
    callbacks=[]
    class Owner:pass
    class Shadow(Owner):
        @property
        def __dict__(self):
            callbacks.append('foreign dictionary')
            return {}
    with pytest.raises(ValueError,match='ordinary_G_original_dictionary_descriptor'):
        _capture_g_layout(Shadow,('value',))
    assert callbacks==[]


def test_actual_semantic_ledger_keeps_original_base_dictionary_and_limit():
    from core.audit.study_job_ledger import SourceDispatchLedger, SemanticStudyJobLedger
    physical=_capture_g_layout(SourceDispatchLedger,('_job_call_limit',))
    empty=_capture_g_layout(SemanticStudyJobLedger,())
    direct=_capture_g_layout(SemanticStudyJobLedger,('_job_call_limit',))
    value=SemanticStudyJobLedger(2)
    assert empty[3] is direct[3] is physical[3]
    assert empty[3].__objclass__ is SourceDispatchLedger
    assert '__dict__' not in vars(SemanticStudyJobLedger)
    assert len(empty[2])==3 and empty[2][1] is SourceDispatchLedger
    assert _read_g_fields(value,direct)=={'_job_call_limit':2}
