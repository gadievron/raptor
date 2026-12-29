"""Check provider matching and block registration in the current pytest session."""

import os

import pytest

from core.testing import provider_access_block as block


def test_the_block_is_on_in_this_session(pytestconfig):
    assert pytestconfig.pluginmanager.is_registered(block)
    assert block._installed or os.environ.get("RAPTOR_TEST_LIVE_LLM") == "1"


@pytest.mark.parametrize("host,expected", [
    ("api.anthropic.com", True), ("API.OpenAI.com.", True), (b"api.openai.com", True),
    ("bedrock-runtime.eu-west-1.amazonaws.com", True),
    ("us-central1-aiplatform.googleapis.com", True), ("example.openai.azure.com", True),
    ("127.0.0.1", False), ("localhost", False), ("example.com", False), (None, False),
])
def test_provider_names(host, expected):
    assert block.is_provider(host, block.provider_hosts()) is expected
