"""Cleanup priority for the scripted study-test runtime owner."""
from types import SimpleNamespace

import pytest

from core.audit.tests import test_study_claim_retention as original
from core.audit import knowledge_runtime


@pytest.mark.parametrize("primary_kind,cleanup_kind,select_cleanup", [
    (KeyboardInterrupt, OSError, False),
    (ValueError, KeyboardInterrupt, True),
    (KeyboardInterrupt, SystemExit, False),
])
def test_failed_study_helper_closes_once_with_exception_priority(
    tmp_path, monkeypatch, primary_kind, cleanup_kind, select_cleanup,
):
    primary = primary_kind("original study failure")
    cleanup = cleanup_kind("original runtime cleanup failure")
    closes = []

    class Runtime:
        def _origin(self, context):
            return object()

        def _register(self, *args, **kwargs):
            pass

        def ready_continuations(self, **kwargs):
            return (object(),)

        def close(self, reason):
            closes.append(reason)
            raise cleanup

    runtime = Runtime()
    monkeypatch.setattr(knowledge_runtime, "AuditKnowledgeRuntime", lambda *a, **k: runtime)

    def fail(*args, **kwargs):
        raise primary

    monkeypatch.setattr(original.orch, "_re_review_study_enriched", fail)
    (tmp_path / "owned.c").write_text("unsigned f(unsigned n) { return n + 1; }\n")
    case = {
        "config": SimpleNamespace(target_path=tmp_path, immediate_verify=False),
        "result": object(), "checklist": {},
    }
    with pytest.raises(BaseException) as caught:
        original._knowledge_reassess(case, object())
    assert caught.value is (cleanup if select_cleanup else primary)
    assert closes == ["owned_test_failed"]
