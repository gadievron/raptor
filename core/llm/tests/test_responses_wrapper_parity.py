"""Responses cache/transcript parity through original admission and builder."""
from dataclasses import replace
import json
import logging

import pytest

from core.audit.attempt_reservations import AttemptReservations
from core.json.utils import save_json
from core.llm import transcript
from core.llm.budget_errors import LLMCallAdmissionRefused
from core.llm.openai_responses import make_responses_client
from core.llm.tests.test_openai_responses import SCHEMA, responses_clients as responses_clients
from core.llm.tests.test_openai_responses_tools import native_client as native_client
from core.llm.tests.test_prepared_attempt_reservation import (
    _sdk_main_metadata as _sdk_main_metadata, sdk_clients as sdk_clients,
)
from core.llm.tool_use import Message, TextBlock
from core.run.report_identity import fresh_identity

pytestmark = pytest.mark.usefixtures("_sdk_main_metadata")


@pytest.fixture
def wrapper_clients(responses_clients, tmp_path):
    b = responses_clients()
    opened = []
    def make(*, caching=False, config=None, bind=True, generic=False):
        selected = replace(b.config, enable_caching=caching) if config is None else config
        if generic:
            selected = replace(selected, primary_model=replace(selected.primary_model,
                openai_api="responses", reasoning_effort="high"))
            client = transcript.build_llm_client(selected)
            client.enable_prepared_admission()
        else:
            client = make_responses_client(selected, reasoning_effort="high")
        opened.append(client)
        if bind:
            run = tmp_path / ("wrapper-run-" + str(len(opened)))
            run.mkdir()
            save_json(run / ".raptor-run.json", {"command": "audit", "status": "running", "reporting_identity": fresh_identity()})
            client.bind_attempt_reservations(AttemptReservations(run, resume=False))
        return client
    try:
        yield b, make
    finally:
        for client in opened:
            for provider in client.providers.values():
                provider.client.close()


def _generate(client, structured):
    if structured:
        return client.generate_structured("public wrapper input", SCHEMA)
    return client.generate("public wrapper input")


@pytest.mark.parametrize("structured", [False, True])
def test_factory_uses_original_authenticated_cache_without_second_wire(wrapper_clients, structured):
    b, make = wrapper_clients
    client = make(caching=True)
    first = _generate(client, structured)
    second = _generate(client, structured)
    assert (second.result if structured else second.content) == (first.result if structured else first.content)
    assert len(b.state["requests"]) == 1 and first.cost > 0 and second.cost == 0
    assert client.reported_spend_usd == pytest.approx(first.cost)
    assert client.pending_usage_reservations == [] and client._prepared_resource_reservations == {}


@pytest.mark.parametrize("structured", [False, True])
def test_factory_records_and_replays_original_generation_without_live_routing(wrapper_clients, structured, monkeypatch, tmp_path):
    b, make = wrapper_clients
    recorder = transcript.TranscriptRecorder(tmp_path / "wrapper-transcript.jsonl")
    monkeypatch.setattr(transcript, "active_transcript", lambda: recorder)
    live = make()
    assert isinstance(live, transcript.TranscriptLLMClient)
    first = _generate(live, structured)
    assert recorder.path.is_file() and len(b.state["requests"]) == 1
    replay = transcript.TranscriptReplayer(recorder.path)
    monkeypatch.setattr(transcript, "active_transcript", lambda: replay)
    offline = make(bind=False)
    second = _generate(offline, structured)
    assert (second.result if structured else second.content) == (first.result if structured else first.content)
    assert len(b.state["requests"]) == 1 and second.cost == 0
    assert offline.providers == {} and offline.reported_spend_usd == 0
    assert offline.config.primary_model.api_key is None
    assert getattr(offline, "_responses_route_constraint", None) is None
    with pytest.raises(transcript.TranscriptError, match="forbidden"):
        offline.primary_provider


@pytest.mark.parametrize("structured", [False, True])
def test_factory_rejects_unselected_route_before_any_cache_read(wrapper_clients, structured, monkeypatch):
    b, make = wrapper_clients
    client = make(caching=True)
    _generate(client, structured)
    reads = []
    name = "_get_cached_structured_response" if structured else "_get_cached_response"
    original = getattr(client, name)
    def observe(*args, **kwargs):
        reads.append(True)
        return original(*args, **kwargs)
    monkeypatch.setattr(client, name, observe)
    alternate = replace(client.config.primary_model, api_base="https://unselected.invalid/v1")
    with pytest.raises(LLMCallAdmissionRefused, match="another route"):
        if structured:
            client.generate_structured("public wrapper input", SCHEMA, model_config=alternate)
        else:
            client.generate("public wrapper input", model_config=alternate)
    assert reads == [] and len(b.state["requests"]) == 1


def test_cached_helper_keeps_original_route_snapshot_after_config_mutation(wrapper_clients):
    b, make = wrapper_clients
    client = make(caching=True)
    _generate(client, False)
    client.config.primary_model.max_tokens += 1
    with pytest.raises(LLMCallAdmissionRefused, match="another route"):
        _generate(client, False)
    assert len(b.state["requests"]) == 1


@pytest.mark.parametrize("stream", [False, True])
def test_native_tool_turns_still_refuse_unadopted_transcript_replay(native_client, stream, monkeypatch, tmp_path):
    b = native_client
    path = tmp_path / "native-replay.jsonl"
    path.write_text(json.dumps({"method": "generate", "response": {"content": "offline"}}) + "\n")
    replay = transcript.TranscriptReplayer(path)
    monkeypatch.setattr(transcript, "active_transcript", lambda: replay)
    with pytest.raises(transcript.TranscriptError, match="not transcript-adopted"):
        if stream:
            list(b.provider.turn_stream([Message("user", [TextBlock("native")])], [], max_retries=0))
        else:
            b.provider.turn([Message("user", [TextBlock("native")])], [], max_retries=0)
    assert b.requests == []


@pytest.mark.parametrize("stream", [False, True])
def test_native_tool_turn_recording_warns_instead_of_claiming_transcript_support(native_client, stream, monkeypatch, tmp_path, caplog):
    b = native_client
    recorder = transcript.TranscriptRecorder(tmp_path / "native-record.jsonl")
    monkeypatch.setattr(transcript, "active_transcript", lambda: recorder)
    if stream:
        from core.llm.tests.test_openai_responses_tools import _events
        from core.llm.tests.test_openai_responses import _response
        import httpx
        b.state["reply"] = lambda request: httpx.Response(200, request=request,
            headers={"content-type": "text/event-stream"}, content=_events(_response("done")))
        with caplog.at_level(logging.WARNING):
            list(b.provider.turn_stream([Message("user", [TextBlock("native")])], [], max_retries=0))
    else:
        with caplog.at_level(logging.WARNING):
            b.provider.turn([Message("user", [TextBlock("native")])], [], max_retries=0)
    assert "calls will NOT be recorded" in caplog.text and not recorder.path.exists()
    assert len(b.requests) == 1


def test_inactive_fallback_configuration_does_not_block_the_wrapper(wrapper_clients):
    b, make = wrapper_clients
    config = replace(b.config, enable_fallback=False, fallback_models=[replace(b.config.primary_model, model_name="gpt-4o")])
    client = make(config=config)
    assert client._prepared_admission_enabled is True and client.providers == {}


def test_active_implicit_chat_fallback_remains_refused(wrapper_clients):
    b, make = wrapper_clients
    config = replace(b.config, enable_fallback=True, fallback_models=[replace(b.config.primary_model, model_name="gpt-4o", openai_api="chat_completions")])
    with pytest.raises(ValueError, match="fallback"):
        make(config=config)
    assert b.state["requests"] == []


@pytest.mark.parametrize("structured", [False, True])
def test_constrained_wrapper_does_not_borrow_unrestricted_cache_entries(wrapper_clients, structured):
    from core.llm.tests.test_openai_responses import _response
    b, make = wrapper_clients
    ordinary = make(caching=True, generic=True)
    bounded = make(caching=True)
    b.state["transform"] = lambda unused: _response('{"answer":"generic"}')
    _generate(ordinary, structured)
    assert len(b.state["requests"]) == 1
    b.state["transform"] = lambda unused: _response('{"answer":"bounded"}')
    result = _generate(bounded, structured)
    assert (result.result if structured else json.loads(result.content)) == {"answer": "bounded"}
    assert len(b.state["requests"]) == 2 and result.cost > 0
    cached = _generate(bounded, structured)
    assert (cached.result if structured else json.loads(cached.content)) == {"answer": "bounded"}
    assert cached.cost == 0 and len(b.state["requests"]) == 2
