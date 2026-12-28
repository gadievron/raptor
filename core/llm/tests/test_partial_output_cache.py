"""Original SDK controls for partial output cache."""
from core.llm.providers import LLMResponse
import pytest
from core.llm.tests.test_prepared_attempt_reservation import (
    _sdk_main_metadata as _sdk_main_metadata, sdk_clients as sdk_clients,
)
pytestmark = pytest.mark.usefixtures("_sdk_main_metadata")


@pytest.mark.parametrize("finish", ["length", "max_tokens", "content_filter"])
def test_cache_writer_cannot_promote_partial_output_to_a_complete_hit(sdk_clients, finish):
    b = sdk_clients(enable_caching=True)
    response = LLMResponse("partial", b.provider.config.model_name, "openai", 1, 0.001, finish)
    key = b.client._get_cache_key("partial", None, response.model, model_config=b.provider.config)
    b.client._save_to_cache(key, response)
    assert b.client._get_cached_response(key) is None


def test_cache_writer_keeps_completed_text(sdk_clients):
    b = sdk_clients(enable_caching=True)
    response = LLMResponse("complete", b.provider.config.model_name, "openai", 1, 0.001, "stop")
    key = b.client._get_cache_key("complete", None, response.model, model_config=b.provider.config)
    b.client._save_to_cache(key, response)
    assert b.client._get_cached_response(key) == "complete"
