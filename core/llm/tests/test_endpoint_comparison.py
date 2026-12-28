"""The provider's own address, written out, is not another endpoint."""

import pytest

from core.llm.entry_endpoint import has_custom_endpoint

@pytest.mark.parametrize("provider, api_base, custom", [
    ("openai", None, False),
    ("openai", "https://api.openai.com/v1/", False),
    ("openai", "https://API.openai.com:443", False),
    ("openai", "http://api.openai.com/v1", True),
    ("openai", "https://api.openai.com.example/v1", True),
    ("openai", "https://api.openai.com@gateway.example/v1", True),
    ("Anthropic", "https://api.anthropic.com/v1", False),
    ("anthropic", "https://gateway.example/v1", True),
    ("gemini", "https://generativelanguage.googleapis.com", False),
    ("mistral", "https://gateway.example/v1", True),
    ("bedrock", "https://bedrock-runtime.eu-west-1.amazonaws.com", False),
    ("bedrock", "https://bedrock-mantle.us-east-1.api.aws/anthropic", False),
    ("bedrock", "https://bedrock-runtime.eu-west-1.amazonaws.com.example", True),
    ("bedrock", "http://bedrock-runtime.eu-west-1.amazonaws.com", True),
    ("bedrock", "https://bedrock-runtime.eu-west-1.amazonaws.com:8443", True),
    ("unknown", "https://gateway.example/v1", True),
    ("openai", "https://api.openai.com:port", True),
    ("openai", ["https://api.openai.com"], True),
])
def test_only_another_address_is_a_custom_endpoint(provider, api_base, custom):
    assert has_custom_endpoint(provider, api_base) is custom
