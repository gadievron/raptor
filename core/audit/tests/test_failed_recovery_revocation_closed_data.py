"""Pure revocation DATA controls; no runtime owner/SDK/grant is constructed."""
from types import GetSetDescriptorType
import pytest
from core.audit import orchestrator as _bootstrap  # noqa: F401
from core.audit import failed_review_recovery as recovery
from core.audit.knowledge_runtime import AuditKnowledgeRuntime
from core.coverage.ordinary_commit import _read_g_fields

@pytest.fixture
def unowned_runtime(monkeypatch):
    assert recovery._RUNTIME_TYPE is AuditKnowledgeRuntime
    value = object.__new__(AuditKnowledgeRuntime)
    layout = recovery._RUNTIME_CLOSE_LAYOUT
    raw = GetSetDescriptorType.__get__(layout[3], value, AuditKnowledgeRuntime)
    assert type(raw) is dict and not raw
    for name in ('_ROWS', '_STATES', '_ENROLLMENTS', '_RECOVERIES'):
        monkeypatch.setattr(recovery, name, {})
    return value, raw

@pytest.mark.parametrize('closed', [False, None, 0, 1, 'True'])
def test_revocation_requires_exact_true(unowned_runtime, closed):
    value, raw = unowned_runtime
    raw['_closed'] = closed
    with pytest.raises(ValueError):
        recovery.retire_original_failed_recoveries(value)
    assert raw['_closed'] is closed
    assert recovery._ENROLLMENTS == recovery._ROWS == recovery._RECOVERIES == {}

def test_revocation_missing_closed_refuses(unowned_runtime):
    value, raw = unowned_runtime
    with pytest.raises(ValueError):
        recovery.retire_original_failed_recoveries(value)
    assert raw == {}

def test_revocation_int_subclass_is_not_true(unowned_runtime):
    class One(int):
        pass
    value, raw = unowned_runtime
    raw['_closed'] = One(1)
    with pytest.raises(ValueError):
        recovery.retire_original_failed_recoveries(value)

def test_revocation_runtime_subclass_refuses(unowned_runtime):
    class Derived(AuditKnowledgeRuntime):
        pass
    value = object.__new__(Derived)
    value.__dict__['_closed'] = True
    with pytest.raises(ValueError):
        recovery.retire_original_failed_recoveries(value)

def test_revocation_changed_layout_refuses_without_hook(unowned_runtime, monkeypatch):
    value, raw = unowned_runtime
    raw['_closed'] = True
    calls = []
    def foreign_getattribute(self, name):
        calls.append(name)
        raise AssertionError('foreign hook executed')
    monkeypatch.setattr(AuditKnowledgeRuntime, '__getattribute__', foreign_getattribute)
    with pytest.raises(ValueError):
        recovery.retire_original_failed_recoveries(value)
    assert calls == []

def test_revocation_513_entry_dictionary_refuses(unowned_runtime):
    value, raw = unowned_runtime
    raw['_closed'] = True
    for i in range(512):
        raw['field_' + str(i)] = None
    assert len(raw) == 513
    with pytest.raises(ValueError):
        recovery.retire_original_failed_recoveries(value)

def test_closed_original_class_foreign_collision_revokes_without_callbacks(unowned_runtime):
    value, raw = unowned_runtime
    calls = []
    class Collision:
        armed = False
        def __hash__(self):
            if self.armed:
                calls.append('hash')
                raise AssertionError('foreign hash executed')
            return hash('_closed')
        def __eq__(self, other):
            if self.armed:
                calls.append('eq')
                raise AssertionError('foreign equality executed')
            return False
    raw['_closed'] = True
    key = Collision()
    raw[key] = object()
    key.armed = True
    # Admission's original whole-dictionary reader remains strict.
    with pytest.raises(ValueError, match='ordinary_G_instance_dictionary_keys'):
        _read_g_fields(value, recovery._RUNTIME_CLOSE_LAYOUT)
    assert calls == []
    recovery.retire_original_failed_recoveries(value)
    recovery.retire_original_failed_recoveries(value)
    assert calls == []
    assert len(raw) == 2
    assert recovery._ENROLLMENTS == recovery._ROWS == recovery._RECOVERIES == {}


def test_physical_panel_drain_retains_rows_when_runtime_keys_are_foreign(unowned_runtime):
    from core.audit import ordinary_primary_publication as publication
    from core.audit import original_panel_handoff as handoff
    runtime, raw = unowned_runtime
    calls = []
    class ForeignKey:
        armed = False
        def __hash__(self):
            if self.armed:
                calls.append('hash')
                raise AssertionError('foreign hash executed')
            return hash('_closed')
        def __eq__(self, other):
            if self.armed:
                calls.append('eq')
                raise AssertionError('foreign equality executed')
            return False
    raw['_closed'] = True
    key = ForeignKey()
    raw[key] = object()
    key.armed = True
    names = ('_SUBMISSIONS', '_SUBMISSION_PINS', '_DISPATCH_LIFETIMES',
             '_DISPATCH_LIFETIME_PINS', '_QUIESCENT_SUBMISSIONS',
             '_QUIESCENT_SESSIONS', '_SESSIONS')
    def snapshot():
        return {name: tuple((id(k), id(v)) for k, v in dict.items(vars(handoff)[name]))
                for name in names}
    before = snapshot()
    queue_before = tuple(map(id, handoff._WORKITEM_WEAK_RETIREMENTS))
    custody = publication._PANEL_WEAK_GC_CUSTODY
    with pytest.raises(ValueError, match='ordinary_G_instance_dictionary_keys'):
        custody[15][2](runtime, custody[12])
    assert handoff.drain_original_panel_destroyed_workitems(runtime) is False
    assert handoff.drain_original_panel_destroyed_workitems(runtime) is False
    assert calls == [] and snapshot() == before
    assert tuple(map(id, handoff._WORKITEM_WEAK_RETIREMENTS)) == queue_before
