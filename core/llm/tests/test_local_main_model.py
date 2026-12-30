"""Code for a local main model goes to a cloud provider only on the user's word."""

from __future__ import annotations

import json
from dataclasses import replace

import pytest

from core.llm import egress
from core.llm.config import ModelConfig
from core.testing.fake_llm import FakeStructuredProvider, make_test_client
from core.testing.stand_in_model import StandInModel

_SCHEMA = {"type": "object", "properties": {"verdict": {"type": "string"}},
           "required": ["verdict"]}
_LOCAL = "http://127.0.0.1:8000/v1"


def _model(name="m", provider="openai", api_base=None, role=None) -> ModelConfig:
    return ModelConfig(provider=provider, model_name=name, api_key="dummy",
                       api_base=api_base, role=role)


@pytest.fixture(autouse=True)
def _no_address_from_the_environment(monkeypatch):
    for name in ("ANTHROPIC_BASE_URL", "OPENAI_BASE_URL"):
        monkeypatch.delenv(name, raising=False)


@pytest.mark.parametrize("address, private", [
    ("http://127.0.0.1:8000/v1", True), ("http://localhost:1234/v1", True),
    ("http://[::1]:8000/v1", True), ("http://0.0.0.0:8000", True),
    ("http://127.1:8000/v1", True), ("http://2130706433/v1", True),
    ("http://10.1.2.3:8000/v1", True), ("https://192.168.1.4/v1", True),
    ("http://172.16.0.9/v1", True), ("http://172.32.0.9/v1", False),
    ("http://100.64.0.1/v1", True), ("http://[fd00::1]/v1", True),
    ("http://[fe80::1%25eth0]/v1", True), ("http://[::ffff:10.0.0.1]/v1", True),
    ("http://gpu:8000/v1", True), ("http://gpu.lan:8000/v1", True),
    ("http://GPU.Local./v1", True), ("http://host.docker.internal:8000/v1", True),
    ("https://api\u3002openai\u3002com/v1", False), ("http://gpu.corp/v1", False),
    ("https://api.openai.com/v1", False), ("https://8.8.8.8/v1", False),
    ("https://127.0.0.1.example.com/v1", False), ("https://10.example.com/v1", False),
    ("https://user:10.0.0.1@example.com/v1", False), ("http://[bad/v1", False), ("", False),
])
def test_which_addresses_are_private(address, private):
    assert egress.is_local_model(_model(api_base=address)) is private


@pytest.mark.parametrize("name, address, local", [
    ("llama3:8b", None, True), ("llama3:8b", "https://ollama.example.com/v1", True),
    ("gpt-oss:120b-cloud", "http://localhost:11434/v1", False),
    ("glm-4.6:cloud", None, False), ("llama3:8b", "https://ollama.com/v1", False),
])
def test_which_ollama_models_are_local(name, address, local):
    assert egress.is_local_model(_model(name, "ollama", address)) is local


@pytest.mark.parametrize("model", ["gpt-5.4", "qwen-coder", ""])
@pytest.mark.parametrize("role", [None, "fallback"])
def test_a_key_from_the_environment_stays_with_its_provider(monkeypatch, model, role):
    from core.llm import config

    monkeypatch.setenv("OPENAI_API_KEY", "from-the-environment")
    monkeypatch.setattr(config, "_operator_primary_override", None)
    entry = {"provider": "openai", "model": model, "role": role}

    def keys(**more):
        monkeypatch.setattr(config, "_get_configured_models", lambda: [{**entry, **more}])
        monkeypatch.setattr(config, "_cached_thinking_model", None)
        monkeypatch.setattr(config, "_thinking_model_checked", False)
        found = {config._model_config_from_entry({**entry, **more}).api_key}
        if role is None:
            main = config._get_default_primary_model(offline=True)
            found.add(main.api_key)
        return found

    assert keys(api_base=_LOCAL) == {"unused"}
    assert keys(api_base=_LOCAL, api_key="own") == {"own"}
    assert keys() == {"from-the-environment"}
    assert keys(api_base="https://gateway.example.com/v1") == {"from-the-environment"}


def test_a_main_model_with_an_unreadable_address_counts_as_local():
    main, spare = _model(api_base="http://[bad/v1"), _model("spare", "anthropic")
    assert egress.is_local_main_model(main) and not egress.may_take_over(spare, main, main)


def test_an_address_from_the_environment_makes_the_main_model_local(monkeypatch):
    main = _model("claude-opus-4-6", "anthropic")
    assert not egress.is_local_main_model(main)
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "http://10.0.0.7:4000")
    assert egress.is_local_main_model(main)
    # A provider known only from the environment was not named as a local model.
    assert not egress.may_take_over(_model("claude-sonnet-4-6", "anthropic"), main, main)


@pytest.fixture
def choose(tmp_path, monkeypatch):
    """The main model for models.json entries and keys in the environment."""
    from core.llm import config, detection

    for name in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY", "MISTRAL_API_KEY",
                 "RAPTOR_LLM_SOCKET", "RAPTOR_LLM_TOKEN_FD", "CLAUDECODE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(config, "_operator_primary_override", None)
    monkeypatch.setattr(config, "_get_available_ollama_models", list)
    monkeypatch.setattr(config._get_default_primary_model, "_local_logged", False, raising=False)

    def chosen(*entries, keys=(), offline=False):
        for name in keys:
            monkeypatch.setenv(name, "cloud-key")
        file = tmp_path / "models.json"
        file.write_text(json.dumps({"models": list(entries)}))
        file.chmod(0o600)
        monkeypatch.setenv("RAPTOR_CONFIG", str(file))
        monkeypatch.setattr(config, "_cached_thinking_model", None)
        monkeypatch.setattr(config, "_thinking_model_checked", False)
        monkeypatch.setattr(detection, "_cached_llm_availability", None)
        return config._get_default_primary_model(offline=offline)

    return chosen


_QWEN = {"provider": "openai", "model": "qwen-coder", "api_base": _LOCAL}
_MISTRAL = {"provider": "openai", "model": "devstral", "api_base": "http://10.0.0.5:8000/v1"}
_GPT = {"provider": "openai", "model": "gpt-5.4", "api_key": "own"}
_CLOUD_KEYS = ("ANTHROPIC_API_KEY", "OPENAI_API_KEY")


@pytest.mark.parametrize("offline", [False, True])
@pytest.mark.parametrize("entries, name", [
    ([_QWEN], "qwen-coder"), ([{**_QWEN, "role": "analysis"}], "qwen-coder"),
    ([{**_QWEN, "provider": "vllm"}], "qwen-coder"),
    ([{**_QWEN, "model": "gpt-5.4"}], "gpt-5.4"),
    ([{"model": "qwen-coder", "api_base": _LOCAL}], "qwen-coder"),
    ([{"provider": "vllm", "api_base": _LOCAL}], "default"),
    ([_QWEN, _MISTRAL], "qwen-coder"), ([_MISTRAL, _QWEN], "devstral"),
    ([{**_GPT, "role": "fallback"}, _QWEN], "qwen-coder"),
    ([{"provider": "ollama", "model": "llama3"}], "llama3"),
    ([{"provider": "Ollama", "model": "llama3"}], "llama3"),
    *(([{"provider": "ollama", "model": "llama3", "role": role}], "llama3")
      for role in ("primary", "main", "Analysis", " code ")),
    ([{"provider": "ollama", "model": "llama3", "role": " Fallback "}], "claude-opus-4-6"),
    # As before: a listed cloud entry and Ollama come first.
    ([_QWEN, _GPT], "gpt-5.4"), ([_QWEN, {"provider": "ollama", "model": "llama3"}], "llama3"),
    ([{**_QWEN, "role": "fallback"}], "claude-opus-4-6"),
])
def test_a_local_entry_comes_before_a_key_in_the_environment(choose, entries, name, offline):
    assert choose(*entries, keys=_CLOUD_KEYS, offline=offline).model_name == name


@pytest.mark.parametrize("missing", ["provider", "model"])
def test_an_incomplete_entry_still_counts_as_local(choose, missing):
    entry = {**_QWEN, "provider": "vllm"}
    del entry[missing]
    main = choose(entry, keys=_CLOUD_KEYS)
    assert egress.is_local_main_model(main)
    assert not egress.may_take_over(_model("spare", "anthropic"), main, main)


def test_a_local_server_does_not_get_the_key_of_the_environment(choose, caplog):
    with caplog.at_level("INFO"):
        main = choose(_QWEN, keys=_CLOUD_KEYS)
    assert (main.api_key, main.api_base) == ("unused", _LOCAL)
    assert "Main model: openai/qwen-coder, the first local server in models.json" in caplog.text
    assert choose({**_QWEN, "api_key": "own"}).api_key == "own"


def test_a_local_server_without_any_key_can_be_used(choose):
    from core.llm.detection import detect_llm_availability

    assert choose(_QWEN).model_name == "qwen-coder"
    assert detect_llm_availability().external_llm
    # An Ollama server that does not answer: no other provider gets the code.
    main = choose({"provider": "Ollama", "model": "llama3"})
    assert (main.provider, main.model_name) == ("ollama", "llama3") and main.api_base
    assert detect_llm_availability().external_llm


@pytest.mark.parametrize("role", ["fallback", "judge", "consensus", "aggregate", "exploit"])
def test_an_entry_with_an_auxiliary_role_is_not_the_main_model(tmp_path, monkeypatch, role):
    from core.llm import config, detection

    file = tmp_path / "models.json"
    file.write_text(json.dumps({"models": [
        {"provider": "openai", "model": "gpt-5.4-pro", "api_key": "dummy", "role": role},
        {"provider": "openai", "model": "gpt-5.4", "api_key": "dummy", "api_base": _LOCAL}]}))
    monkeypatch.setenv("RAPTOR_CONFIG", str(file))
    monkeypatch.setattr(config, "_operator_primary_override", None)
    monkeypatch.setattr(config, "_cached_thinking_model", None)
    monkeypatch.setattr(config, "_thinking_model_checked", False)
    monkeypatch.setattr(detection, "_cached_llm_availability", None)
    assert config._get_best_thinking_model().api_base == _LOCAL
    # A file without any other entry is used as it is.
    file.write_text(json.dumps({"models": json.loads(file.read_text())["models"][:1]}))
    monkeypatch.setattr(config, "_cached_thinking_model", None)
    monkeypatch.setattr(config, "_thinking_model_checked", False)
    assert config._get_best_thinking_model().model_name == "gpt-5.4-pro"
    assert detection._config_has_keyed_models()


@pytest.mark.parametrize("address, starts", [(_LOCAL, False), (None, True)])
def test_a_local_main_model_gets_no_compiler_flags_from_claude_code(
        tmp_path, monkeypatch, address, starts):
    import shutil

    from core.build.build_detector import BuildDetector
    from core.llm import config

    looked_at = []
    monkeypatch.setattr(shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr("os.path.realpath", lambda path, **_: looked_at.append(path) or "/elsewhere")
    monkeypatch.setattr(config, "get_configured_models", list)
    monkeypatch.setattr(config, "_get_default_primary_model",
                        lambda **_: _model(api_base=address))
    assert BuildDetector(tmp_path)._cc_suggest_flags([{"file": "a.c", "error": "x"}], "cpp") is None
    assert ("/usr/bin/claude" in looked_at) == starts


@pytest.mark.parametrize("main, tried", [
    (("openai", _LOCAL), ["main", "near", "named", "ollama"]),
    (("vllm", "http://10.0.0.5:8000/v1"), ["main", "near", "named", "ollama"]),
    (("ollama", None), ["main", "near", "named", "ollama"]),
    (("mistral", None), ["main", "near", "far", "named"]),
], ids=["this-machine", "private-address", "ollama", "cloud"])
@pytest.mark.parametrize("structured", [False, True])
def test_who_takes_over(tmp_path, monkeypatch, main, tried, structured):
    asked = []

    class Unreachable(FakeStructuredProvider):
        def __init__(self, config):
            super().__init__({})
            self.config = config

        def generate(self, *_args, **_kwargs):
            asked.append(self.config.model_name)
            raise RuntimeError("not reachable")

        generate_structured = generate

    monkeypatch.setattr("core.llm.client.create_provider", Unreachable)
    client = make_test_client(tmp_path, enable_caching=False)
    client.config.enable_fallback = True
    client.config.primary_model = _model("main", *main)
    client.config.fallback_models = [
        _model("near", "openai", "http://localhost:8001/v1"),
        _model("far", "anthropic"),
        _model("named", "openai", "https://api.openai.com/v1", " Fallback "),
        _model("ollama", "ollama")]
    with pytest.raises(RuntimeError) as failure:
        _ask(client, structured)
    assert asked == tried
    assert ("did not move to anthropic" in str(failure.value)) == ("far" not in tried)


def test_a_second_cloud_opinion_does_not_move_on_either(tmp_path):
    client = make_test_client(tmp_path, enable_caching=False)
    client.config.enable_fallback = True
    client.config.primary_model = _model("main", "openai", _LOCAL)
    judge, spare = _model("judge", "gemini", role="judge"), _model("spare", "anthropic")
    client.config.fallback_models = [judge, spare]
    assert client._models_to_try(judge) == ([judge], [spare])


def _ask(client, structured):
    if structured:
        return client.generate_structured("question", _SCHEMA)
    return client.generate("question")


@pytest.fixture
def servers(tmp_path, monkeypatch):
    """A client with a local main model and a cloud key, both served on loopback."""
    from core.llm import client as module

    pytest.importorskip("openai")
    with StandInModel() as local, StandInModel() as cloud:
        create = module.create_provider

        def cloud_goes_to_its_stand_in(config):
            if config.provider == "anthropic":
                config = replace(config, provider="openai", api_base=cloud.url)
            return create(config)

        monkeypatch.setattr(module, "create_provider", cloud_goes_to_its_stand_in)
        client = make_test_client(tmp_path, enable_caching=False)
        client.config.enable_fallback = True
        client.config.primary_model = _model("qwen", "openai", local.url)
        client.config.fallback_models = [_model("claude-opus-4-6", "anthropic")]
        yield client, local, cloud


@pytest.mark.parametrize("entry, running", [
    ({"provider": "openai", "model": "gpt-4.1", "api_base": "http://me:word@127.0.0.1:9/v1"}, []),
    ({"provider": "ollama", "model": "llama3", "api_base": "http://127.0.0.1:9/v1"}, []),
    (None, ["ollama/gemma"]),
], ids=["listed-server", "listed-ollama", "nothing-listed"])
def test_an_unlisted_ollama_does_not_replace_a_listed_model(
        choose, tmp_path, monkeypatch, entry, running):
    from core.llm import config, detection

    choose(*[entry] if entry else [])
    for module in (config, detection):
        monkeypatch.setattr(module, "_get_available_ollama_models", lambda: ["gemma"])
    chosen = config.LLMConfig()
    assert [f"{model.provider}/{model.model_name}" for model in chosen.fallback_models
            if model.provider == "ollama" and model.model_name == "gemma"] == running
    if entry is None:
        return
    client = make_test_client(tmp_path, enable_caching=False)
    client.config.enable_fallback = True
    client.config.primary_model = chosen.primary_model
    client.config.fallback_models = chosen.fallback_models
    with pytest.raises(RuntimeError) as failure:
        client.generate("question")
    name = f"{entry['provider']}/{entry['model']}"
    assert f"Failed: {name} (server http://127.0.0.1:9)." in str(failure.value)
    assert "word" not in str(failure.value)


@pytest.mark.parametrize("structured", [False, True])
@pytest.mark.parametrize("task", ["verdict_binary", "classify", "audit"])
def test_a_local_main_model_also_does_the_short_tasks(servers, task, structured):
    from core.llm.config import LLMConfig

    client, local, cloud = servers
    client.config.specialized_models = LLMConfig(
        primary_model=client.config.primary_model, fallback_models=[]).specialized_models
    answer = (client.generate_structured("question", _SCHEMA, task_type=task) if structured
              else client.generate("question", task_type=task))
    assert (answer.model, local.requests, cloud.requests) == ("qwen", 1, 0)
    public = replace(client.config.primary_model, api_base="https://gateway.example.com/v1")
    assert LLMConfig(primary_model=public, fallback_models=[]).specialized_models


_NO_KEY_NOTE = ("The entry for openai/qwen in models.json has no api_key. RAPTOR no longer "
                "sends a key from the environment to a local server.")


@pytest.mark.parametrize("structured", [False, True])
@pytest.mark.parametrize("key, status, told", [
    ("unused", 401, True), ("unused", 403, True), ("own", 401, False), ("unused", 400, False)])
def test_a_refusal_for_want_of_a_key_says_what_to_do(
        servers, monkeypatch, caplog, structured, key, status, told):
    from core.llm.tool_use.types import Message, TextBlock

    client, local, cloud = servers
    local.mode = f"status:{status}"
    client.config.primary_model.api_key = key
    with pytest.raises(RuntimeError) as failure:
        _ask(client, structured)
    assert (_NO_KEY_NOTE in str(failure.value)) == told
    assert (_NO_KEY_NOTE in caplog.text) == told
    assert cloud.requests == 0
    turn = client._get_provider(client.config.primary_model).turn(
        [Message("user", [TextBlock("question")])], [])
    assert (_NO_KEY_NOTE in turn.error_message) == told
    # Another model answers: the reason is in the log.
    client.config.fallback_models[0].role = "fallback"
    caplog.clear()
    assert _ask(client, structured).model == "claude-opus-4-6"
    assert (_NO_KEY_NOTE in caplog.text) == told


@pytest.mark.parametrize("fault, structured", [
    ("no package", False), ("no package", True),
    ("server down", False), ("server down", True),
    ("error in the middle", False), ("error in the middle", True),
])
def test_nothing_reaches_the_cloud(servers, monkeypatch, fault, structured):
    from core.llm import client as module

    client, local, cloud = servers
    if fault == "no package":
        create = module.create_provider

        def without_the_package(config):
            if config.provider == "openai":
                raise RuntimeError("the openai package is not installed")
            return create(config)

        monkeypatch.setattr(module, "create_provider", without_the_package)
    elif fault == "server down":
        client.config.primary_model = _model("qwen", "openai", "http://127.0.0.1:9/v1")
    else:
        _ask(client, structured)
        assert local.requests == 1
        local.mode = "http"
    with pytest.raises(RuntimeError) as failure:
        _ask(client, structured)
    assert cloud.requests == 0
    text = str(failure.value)
    assert "Failed: openai/qwen (server http://127.0.0.1:" in text
    assert "did not move to anthropic because the main model openai/qwen is local" in text
    assert ('{"provider": "anthropic", "model": "claude-opus-4-6", "role": "fallback"}'
            in text)
    if fault == "no package":
        assert "the openai package is not installed" in text


@pytest.mark.parametrize("structured", [False, True])
def test_a_cloud_model_named_as_fallback_answers(servers, structured):
    client, local, cloud = servers
    local.mode = "http"
    client.config.fallback_models[0].role = "fallback"
    assert _ask(client, structured).model == "claude-opus-4-6"
    assert cloud.requests == 1
