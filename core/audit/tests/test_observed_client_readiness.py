"""Scoped client views finish definition initialization before helper handoff."""
import sys

import pytest

from core.audit import knowledge_calls as owner
from core.audit.tests.test_knowledge_calls import Client


def test_scoped_capture_finishes_dispatch_definitions_without_admitting_work():
    client = Client()
    admissions = []
    assert owner.observed_client(None) is None
    assert owner.observed_client(client) is client
    with owner.owned_call_scope(lambda *args: admissions.append(args) or True):
        view = owner.observed_client(client, purpose="review")
        assert all(name in sys.modules for name in (
            "core.audit.ordinary_primary_publication", "core.audit.original_glance_members",
            "core.audit.original_flow_members", "core.audit.knowledge_study",
            "core.audit.ordinary_primary_native",
        ))
        assert client.calls == 0 and admissions == []
        assert owner.observed_client(view, purpose="review") is view
        assert view.generate() == {"ok": True}
        assert admissions == [("review", "generate")]
    with pytest.raises(owner.KnowledgeCallRefused, match="scope_closed"):
        view.generate()
    assert client.calls == 1


@pytest.mark.parametrize("error_type", [ImportError, KeyboardInterrupt])
def test_capture_readiness_failure_propagates_before_any_admission(monkeypatch, error_type):
    client = Client()
    admissions = []
    primary = error_type("definition initialization stopped")

    def fail():
        raise primary

    monkeypatch.setattr(owner, "_prepare_observed_dispatch", fail)
    with owner.owned_call_scope(lambda *args: admissions.append(args) or True):
        with pytest.raises(error_type) as caught:
            owner.observed_client(client)
        assert caught.value is primary
    assert admissions == [] and client.calls == 0


def test_unscoped_and_idempotent_capture_do_not_initialize_again(monkeypatch):
    client = Client()
    with owner.owned_call_scope(lambda *args: True):
        view = owner.observed_client(client)
        def unexpected():
            raise AssertionError("no additional readiness work expected")
        monkeypatch.setattr(owner, "_prepare_observed_dispatch", unexpected)
        assert owner.observed_client(view) is view
    assert owner.observed_client(client) is client
    assert owner.observed_client(None) is None
