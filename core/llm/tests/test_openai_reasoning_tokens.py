"""Unit tests for the OpenAI reasoning-model token/temperature contract.

gpt-5.x and the o1/o3/o4 families reject the legacy ``max_tokens`` param
(require ``max_completion_tokens``) and only accept the default
``temperature``. These tests pin the classifier + kwargs builder so the
provider never regresses to sending the wrong params (which 400s every
gpt-5.x call). See core/llm/providers.py.
"""
import sys
from pathlib import Path

# core/llm/tests/test_openai_reasoning_tokens.py -> parents[3] = repo root
REPO = Path(__file__).resolve().parents[3]
if __name__ == "__main__":
    sys.path.insert(0, str(REPO))

from core.llm.providers import (  # noqa: E402
    _is_openai_reasoning_model,
    _openai_sampling_kwargs,
)


def test_reasoning_models_detected():
    for m in ("gpt-5", "gpt-5.4", "gpt-5.5", "gpt-5.5-pro",
              "openai/gpt-5.5", "o1", "o3-mini", "o4-mini"):
        assert _is_openai_reasoning_model(m), m


def test_classic_models_not_detected():
    for m in ("gpt-4.1", "gpt-4o", "gpt-4o-mini", "gpt-4-turbo",
              "claude-opus-4-8", "qwen3", "", None):
        assert not _is_openai_reasoning_model(m), m


def test_future_reasoning_models_detected_by_version():
    # gpt-6+/o5+ don't exist yet but must be treated as reasoning when they
    # ship — detection is version-gated, not a literal name list.
    for m in ("gpt-6", "gpt-6-mini", "gpt-10", "openai/gpt-6",
              "o5", "o5-pro", "o6-mini"):
        assert _is_openai_reasoning_model(m), m


def test_non_reasoning_o_prefix_names_not_detected():
    # Names that merely start with 'o' but aren't o-series reasoning models.
    for m in ("olmo", "olmo-2", "orca-2", "openchat"):
        assert not _is_openai_reasoning_model(m), m


def test_reasoning_kwargs_use_max_completion_tokens_and_drop_temperature():
    kw = _openai_sampling_kwargs("gpt-5.5", 1234, temperature=0.7)
    assert kw == {"max_completion_tokens": 1234}
    assert "max_tokens" not in kw
    assert "temperature" not in kw


def test_classic_kwargs_keep_legacy_params():
    kw = _openai_sampling_kwargs("gpt-4o", 1234, temperature=0.7)
    assert kw == {"max_tokens": 1234, "temperature": 0.7}


def test_classic_kwargs_omit_temperature_when_none():
    kw = _openai_sampling_kwargs("gpt-4o", 999, temperature=None)
    assert kw == {"max_tokens": 999}


def test_configured_high_effort_uses_json_review_and_default_dispatcher(monkeypatch, tmp_path):
    import json
    import pytest
    instructor = pytest.importorskip("instructor")
    pytest.importorskip("openai")

    from core.llm import config as llm_config
    from core.llm.providers import OpenAICompatibleProvider

    models = tmp_path / "models.json"
    models.write_text(json.dumps({"models": [{
        "provider": "openai", "model": "gpt-6-sol",
        "role": "thinking", "reasoning_effort": "high",
    }]}))
    models.chmod(0o600)
    monkeypatch.setenv("RAPTOR_CONFIG", str(models))
    monkeypatch.setenv("OPENAI_API_KEY", "inert")
    monkeypatch.setattr(llm_config, "_cached_thinking_model", None)
    monkeypatch.setattr(llm_config, "_thinking_model_checked", False)

    selected = llm_config._get_best_thinking_model()
    assert selected is not None
    assert selected.reasoning_effort == "high"
    assert selected.api_base is None
    provider = OpenAICompatibleProvider(selected)
    assert provider.instructor_client.mode is instructor.Mode.JSON
    assert provider._tool_use_unsupported is True
    assert _openai_sampling_kwargs(
        selected.model_name, 1000, reasoning_effort=selected.reasoning_effort,
    ) == {"max_completion_tokens": 1000, "reasoning_effort": "high"}


def test_custom_openai_base_is_preserved():
    from core.llm.config import _model_config_from_entry

    selected = _model_config_from_entry({
        "provider": "openai", "model": "gpt-6-sol",
        "api_base": "https://example.invalid/v1", "reasoning_effort": "high",
    })
    assert selected.api_base == "https://example.invalid/v1"
    assert selected.reasoning_effort == "high"


def test_default_gpt6_sol_effort_uses_json_mode():
    import pytest
    instructor = pytest.importorskip("instructor")
    pytest.importorskip("openai")

    from core.llm.config import ModelConfig
    from core.llm.providers import OpenAICompatibleProvider

    provider = OpenAICompatibleProvider(ModelConfig(
        provider="openai", model_name="gpt-6-sol", api_key="inert",
    ))
    assert provider.instructor_client.mode is instructor.Mode.JSON
    assert provider._tool_use_unsupported is True


if __name__ == "__main__":
    test_reasoning_models_detected()
    test_classic_models_not_detected()
    test_future_reasoning_models_detected_by_version()
    test_non_reasoning_o_prefix_names_not_detected()
    test_reasoning_kwargs_use_max_completion_tokens_and_drop_temperature()
    test_classic_kwargs_keep_legacy_params()
    test_classic_kwargs_omit_temperature_when_none()
    print("all reasoning-token tests passed")
