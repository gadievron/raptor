"""A model call asks the audit about its reviews only if the audit is loaded."""
import sys
from types import ModuleType

import pytest

from core.llm import client
from core.testing import FakeStructuredProvider, install_provider, make_test_client

_NAME = "core.audit.ordinary_warm_cache"


@pytest.mark.parametrize("state", ["not loaded", "still loading", "loaded"])
def test_only_a_completely_loaded_audit_is_asked(monkeypatch, state):
    module = ModuleType(_NAME)
    if state == "loaded":
        module.LOADED = True
    monkeypatch.setitem(sys.modules, _NAME, module)
    if state == "not loaded":
        monkeypatch.delitem(sys.modules, _NAME)
    assert client._loaded_audit_reviews() is (module if state == "loaded" else None)


@pytest.mark.fresh_process
def test_model_calls_of_other_commands_do_not_load_the_audit(tmp_path):
    loaded = {name for name in sys.modules if name.startswith("core.audit")}
    assert _NAME not in loaded
    asking = make_test_client(tmp_path)
    provider = FakeStructuredProvider({"verdict": "safe"}, raw='{"verdict":"safe"}')
    install_provider(asking, provider)
    schema = {"type": "object", "properties": {"verdict": {"type": "string"}}}
    answers = [asking.generate_structured("One question.", schema) for _ in range(2)]
    assert [answer.cached for answer in answers] == [False, True] and provider.calls == 1
    assert {name for name in sys.modules if name.startswith("core.audit")} == loaded


@pytest.mark.fresh_process
def test_the_audit_says_that_it_is_loaded():
    from core.audit import ordinary_warm_cache
    assert client._loaded_audit_reviews() is ordinary_warm_cache


@pytest.mark.fresh_process
def test_a_recording_client_can_ask_while_the_audit_is_loaded(tmp_path):
    from core.audit import ordinary_warm_cache  # noqa: F401
    from core.llm.transcript import TranscriptLLMClient, TranscriptRecorder
    asking = make_test_client(tmp_path)
    asking.__class__ = TranscriptLLMClient
    asking.transcript_session = TranscriptRecorder(tmp_path / "transcript.jsonl")
    provider = FakeStructuredProvider({"verdict": "safe"}, raw='{"verdict":"safe"}')
    install_provider(asking, provider)
    schema = {"type": "object", "properties": {"verdict": {"type": "string"}}}
    answers = [asking.generate_structured("One question.", schema) for _ in range(2)]
    assert [answer.cached for answer in answers] == [False, True] and provider.calls == 1
