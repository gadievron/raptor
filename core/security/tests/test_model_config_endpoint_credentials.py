"""Model representations must redact endpoint credentials, not alter endpoints."""

import logging

import pytest

from core.llm.config import ModelConfig


@pytest.mark.parametrize(
    ("endpoint", "secret"),
    [
        ("https://fixture:SYNTHETIC-PASSWORD-A@api.example.invalid/v1",
         "SYNTHETIC-PASSWORD-A"),
        ("https://SYNTHETIC-USER-KEY@api.example.invalid/v1",
         "SYNTHETIC-USER-KEY"),
        ("https://SYNTHETIC-USER-KEY:placeholder@api.example.invalid/v1",
         "SYNTHETIC-USER-KEY"),
        ("https://api.example.invalid/v1?api_key=SYNTHETIC-QUERY-A&region=west",
         "SYNTHETIC-QUERY-A"),
        ("https://api.example.invalid/v1#access_token=SYNTHETIC-FRAGMENT-A",
         "SYNTHETIC-FRAGMENT-A"),
        ("https://api.example.invalid/v1?api%5Fkey=SYNTHETIC-ENCODED-A",
         "SYNTHETIC-ENCODED-A"),
        ("https://fixture:SYNTHETIC-MALFORMED-A@[invalid/v1",
         "SYNTHETIC-MALFORMED-A"),
        ("https://api.example.invalid/v1?api_key=SYNTHETIC'CREDENTIAL-TAIL-A&region=west",
         "CREDENTIAL-TAIL-A"),
        ("https://api.example.invalid/v1#access_token=SYNTHETIC'CREDENTIAL-TAIL-B",
         "CREDENTIAL-TAIL-B"),
        ("https://api.example.invalid/v1?padding=" + "x" * 8192
         + "&api_key=SYNTHETIC-LONG-QUERY", "SYNTHETIC-LONG-QUERY"),
    ],
    ids=["password", "userinfo-token", "username-token", "query", "fragment",
         "encoded-query-name", "malformed-authority", "quoted-query-value",
         "quoted-fragment-value", "oversized-url"],
)
def test_endpoint_credentials_are_absent_from_representations(endpoint, secret):
    config = ModelConfig(
        provider="openai", model_name="fixture-model",
        api_key="SYNTHETIC-INLINE-KEY", api_base=endpoint,
    )
    record = logging.LogRecord(
        "fixture", logging.DEBUG, __file__, 1, "model: %r", (config,), None,
    )
    for rendered in (repr(config), str(config), str(ValueError(config)), record.getMessage()):
        assert secret not in rendered
        assert "SYNTHETIC-INLINE-KEY" not in rendered
        assert "fixture-model" in rendered
        assert "openai" in rendered
    # Formatting must leave the exact transport values intact.
    assert config.api_base == endpoint
    assert config.api_key == "SYNTHETIC-INLINE-KEY"


@pytest.mark.parametrize("endpoint", [
    None, "", "https://api.example.invalid/v1",
    "https://api.example.invalid/v1?region=west",
    "https://api.example.invalid/v1?flag",
], ids=["none", "empty", "plain", "region", "bare-query-flag"])
def test_endpoint_without_credentials_keeps_its_representation(endpoint):
    config = ModelConfig(provider="openai", model_name="fixture-model", api_base=endpoint)
    assert f"api_base={endpoint!r}" in repr(config)
    assert "api_key=None" in repr(config)
    assert config.api_base == endpoint
