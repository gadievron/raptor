"""A models.json that cannot be used is no reason to choose another model."""

from __future__ import annotations

import logging

import pytest

from core.llm import config, detection
from core.llm._models_config_custody import UnusableModelsConfigError

_SECRET = "dummy-text-from-the-file"
_BROKEN = f'// list\n{{"models": [\n  {{"model": "{_SECRET}" "provider": "openai"}}\n]}}\n'


@pytest.fixture
def models_json(tmp_path, monkeypatch):
    for name in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY"):
        monkeypatch.setenv(name, "cloud-key")
    monkeypatch.setattr(config, "_operator_primary_override", None)
    monkeypatch.setattr(config, "_cached_thinking_model", None)
    monkeypatch.setattr(config, "_thinking_model_checked", False)
    monkeypatch.setattr(config, "_get_available_ollama_models", list)
    monkeypatch.setattr(detection, "_cached_llm_availability", None)
    file = tmp_path / "models.json"
    monkeypatch.setenv("RAPTOR_CONFIG", str(file))

    def write(content):
        file.write_bytes(content if isinstance(content, bytes) else content.encode())
        file.chmod(0o600)
        return file

    return write


@pytest.mark.parametrize("content, reason", [
    (_BROKEN, "It is not valid JSON: line 3, column "),
    (f'{{"models": [{{"model": "{_SECRET}"', "It is not valid JSON: line 1, column "),
    (f'"{_SECRET}"', "It is neither an object nor a list."),
    ("1", "It is neither an object nor a list."),
    (f'{{"model": "{_SECRET}"}}', '"models" is missing.'),
    ('{"models": null}', '"models" is not a list.'),
    (f'{{"models": {{"model": "{_SECRET}"}}}}', '"models" is not a list.'),
    (f'{{"models": [{{}}, "{_SECRET}"]}}', "Entry 2 is not an object."),
    ("[1]", "Entry 1 is not an object."),
    (b'{"models": "\xff' + _SECRET.encode() + b'"}', "It is not UTF-8 text."),
], ids=["comma", "cut-off", "text", "number", "no-models", "models-null",
        "models-object", "second-entry", "bare-list", "not-utf-8"])
def test_no_model_is_chosen(models_json, caplog, content, reason):
    file = models_json(content)
    for choose in (config._get_default_primary_model, config.LLMConfig,
                   config.get_configured_models):
        with pytest.raises(UnusableModelsConfigError) as refusal:
            choose()
        for text in (str(refusal.value), refusal.value.brief):
            assert str(file) in text and reason in text
            assert _SECRET not in text
        assert "\n" not in refusal.value.brief
        assert refusal.value.code == str(refusal.value)
        assert refusal.value.__suppress_context__
    assert _SECRET not in caplog.text


def test_agentic_and_cve_diff_take_no_other_model(models_json):
    from packages.cve_diff.cve_diff.llm.auth import default_model_id
    from packages.llm_analysis.orchestrator import build_llm_config_from_flags

    models_json(_BROKEN)
    assert detection.detect_llm_availability().external_llm  # From the key alone.
    for choose in (lambda: build_llm_config_from_flags(auto_detect=True), default_model_id):
        with pytest.raises(UnusableModelsConfigError):
            choose()


@pytest.mark.fresh_process
def test_agentic_refuses_exposed_keys(models_json):
    from core.llm.models_config_perm import WorldReadableModelsConfigError
    from packages.llm_analysis.orchestrator import build_llm_config_from_flags

    file = models_json('{"models": [{"provider": "openai", "model": "m", "api_key": "k"}]}')
    file.chmod(0o644)
    with pytest.raises(WorldReadableModelsConfigError):
        build_llm_config_from_flags(auto_detect=True)


def test_a_file_that_cannot_be_opened_is_refused(models_json, monkeypatch):
    from core.json import utils

    def denied(*_args, **_kwargs):
        raise PermissionError(13, "Permission denied")

    models_json("[]")
    monkeypatch.setattr(utils, "_read_text_gated", denied)
    with pytest.raises(UnusableModelsConfigError, match=r"cannot be read \(Permission denied\)"):
        config._get_default_primary_model()


@pytest.mark.parametrize("content", [None, "", "// nothing yet\n", "[]", "{}", "null", '{"models": []}'])
def test_a_missing_or_empty_list_still_allows_a_key(models_json, content):
    if content is not None:
        models_json(content)
    assert config._get_default_primary_model().provider == "anthropic"


@pytest.mark.fresh_process
@pytest.mark.parametrize("content, reason", [
    (_BROKEN, "line 3, column"), ('{"models": null}', '"models" is not a list.')])
def test_a_step_that_can_do_without_a_model_says_it_in_one_line(
        models_json, caplog, content, reason):
    from core.llm.dispatcher.auth import CredentialStore, seed_from_config
    from core.startup import init
    from packages.sca.llm import get_llm_client

    models_json(content)
    with caplog.at_level(logging.WARNING):
        seed_from_config(CredentialStore())
        assert get_llm_client() is None
    said = [record.getMessage() for record in caplog.records]
    assert len(said) == 2 and all(reason in line and "\n" not in line for line in said)
    lines, warnings = init.check_llm()
    assert lines == ["   llm: none until models.json is corrected"]
    assert reason in warnings[-1] and "\n" not in warnings[-1]
