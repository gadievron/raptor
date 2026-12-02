"""SOURCE-only Scope field identity; not a native owner/admission witness.

Uses the actual maintained Scope factory/ContextVar, never inserts a Scope or
controller into a registry. Requires the matching new optional A field/API.
"""
import pytest
from core.audit.knowledge_calls import owned_call_scope, _current
from core.audit import knowledge_resume_journal as journal


def test_actual_scope_factory_callback_identity_without_execution():
    called = []
    def preparation():
        called.append(True)
        raise AssertionError("stamp/comparison must never run preparation")
    with owned_call_scope(lambda *_: True, preparation_validity=preparation):
        scope = _current.get()
        stamp = journal._scope_stamp(scope)
        assert stamp[5] is preparation and journal._scope_unchanged(scope, stamp)
        assert called == []
        scope.preparation_validity = lambda: True  # Private replacement fault only.
        assert not journal._scope_unchanged(scope, stamp)
        assert called == []


def test_actual_scope_none_and_old_abi_stamp_cannot_alias():
    with owned_call_scope(lambda *_: True):
        scope = _current.get()
        stamp = journal._scope_stamp(scope)
        assert len(stamp) == 6 and stamp[5] is None
        assert journal._scope_unchanged(scope, stamp)
        assert not journal._scope_unchanged(scope, stamp[:5])


def test_private_malformed_callback_rejected_without_coercion():
    with owned_call_scope(lambda *_: True):
        scope = _current.get()
        stamp = journal._scope_stamp(scope)
        scope.preparation_validity = False  # Private corruption, not public producer.
        with pytest.raises(ValueError, match="preparation_callback_invalid"):
            journal._scope_stamp(scope)
        assert not journal._scope_unchanged(scope, stamp)
