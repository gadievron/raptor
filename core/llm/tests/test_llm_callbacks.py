"""Tests for LLMClient initialization, error detection, and log sanitization.

Replaces the old LiteLLM callback tests. Now tests the provider-based
architecture (OpenAI SDK + Anthropic SDK) without any LiteLLM dependency.
"""

from core.testing.threads import retiring_threads


import pytest
import re
import sys
from pathlib import Path
from unittest.mock import patch, MagicMock

# Add parent directories to path for imports
# packages/llm_analysis/tests/test_llm_callbacks.py -> repo root
if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).parents[3]))

from core.testing.module_registry import mock_module_registry

import core.llm.client as _client_mod
from core.llm.client import (
    LLMClient,
    _is_auth_error,
    _is_quota_error,
    _sanitize_log_message,
)
from core.llm.config import LLMConfig, ModelConfig
from core.llm.providers import LLMResponse


@pytest.fixture(autouse=True)
def _reset_banner_flag(monkeypatch):
    """Pin fresh banner latches and restore the caller's values."""
    for name in (
        "_MODEL_BANNER_SHOWN", "_TRANSPORT_BANNER_SHOWN",
        "_UNCAPPED_BANNER_SHOWN", "_DEFAULT_CEILING_LOG_SHOWN",
    ):
        monkeypatch.setattr(_client_mod, name, False)


class TestLLMClientInit:
    """Verify LLMClient initializes correctly without litellm."""

    @patch("core.llm.detection.detect_llm_availability")
    def test_init_works_without_litellm(self, mock_detect):
        """LLMClient should initialize without importing litellm."""
        mock_detect.return_value = MagicMock(
            external_llm=True, claude_code=False, llm_available=True
        )
        config = LLMConfig(
            primary_model=ModelConfig(
                provider="openai",
                model_name="gpt-5.2",
                api_key="sk-test",
            ),
            fallback_models=[],
        )

        # Ensure litellm is NOT required
        with mock_module_registry({"litellm": None}):
            client = LLMClient(config)

        assert client is not None
        assert client.total_cost == 0.0
        assert client.request_count == 0

    @patch("core.llm.detection.detect_llm_availability")
    def test_init_warns_when_no_llm_available(self, mock_detect):
        """LLMClient warns when no external LLM is available."""
        mock_detect.return_value = MagicMock(
            external_llm=False, claude_code=False, llm_available=False
        )
        config = LLMConfig(
            primary_model=None,
            fallback_models=[],
        )

        # Capture warning calls from the logger
        warning_messages = []
        with patch("core.llm.client.logger") as mock_logger:
            mock_logger.warning = lambda msg, *a, **kw: warning_messages.append(msg)
            mock_logger.info = MagicMock()
            mock_logger.debug = MagicMock()
            LLMClient(config)

        assert any("No external LLM available" in msg or "no primary model" in msg.lower()
                    for msg in warning_messages), (
            f"Expected warning about no LLM. Got: {warning_messages}"
        )


class TestIsAuthError:
    """Verify _is_auth_error detects auth errors from both SDKs."""

    def test_detects_openai_authentication_error(self):
        """Detect openai.AuthenticationError by type."""
        try:
            import openai
            # Create a mock AuthenticationError
            mock_response = MagicMock()
            mock_response.status_code = 401
            mock_response.headers = {}
            error = openai.AuthenticationError(
                message="Invalid API key",
                response=mock_response,
                body=None,
            )
            assert _is_auth_error(error) is True
        except ImportError:
            pytest.skip("openai SDK not installed")

    def test_detects_anthropic_authentication_error(self):
        """Detect anthropic.AuthenticationError by type."""
        try:
            import anthropic
            mock_response = MagicMock()
            mock_response.status_code = 401
            mock_response.headers = {}
            error = anthropic.AuthenticationError(
                message="Invalid API key",
                response=mock_response,
                body=None,
            )
            assert _is_auth_error(error) is True
        except (ImportError, TypeError):
            pytest.skip("anthropic SDK not installed or constructor incompatible")

    def test_detects_string_based_401(self):
        """Detect auth errors from string indicators."""
        assert _is_auth_error(Exception("HTTP 401 Unauthorized")) is True

    def test_detects_string_based_invalid_api_key(self):
        """Detect 'invalid api key' in error message."""
        assert _is_auth_error(Exception("Error: invalid api key provided")) is True

    def test_detects_string_based_permission_denied(self):
        """Detect 'permission denied' in error message."""
        assert _is_auth_error(Exception("permission denied for resource")) is True

    def test_non_auth_error_returns_false(self):
        """Non-auth errors should return False."""
        assert _is_auth_error(Exception("Connection timeout")) is False
        assert _is_auth_error(ValueError("bad value")) is False

    def test_bare_401_digits_do_not_false_positive(self):
        """"401"/"403" need status context — stack-trace line numbers
        and ids containing the digits must not classify as auth (which
        feeds phase-abort style consumers and telemetry labels)."""
        assert _is_auth_error(
            Exception('File "worker.py", line 401, in call'),
        ) is False
        assert _is_auth_error(
            Exception("request id req-401-abc failed to parse"),
        ) is False
        assert _is_auth_error(Exception("read 403 bytes from pipe")) is False

    def test_context_anchored_401_still_detected(self):
        """Genuine auth shapes keep classifying after the anchoring."""
        assert _is_auth_error(Exception("Error code: 401 - bad key")) is True
        assert _is_auth_error(Exception("403 Forbidden")) is True
        assert _is_auth_error(
            Exception("api key not valid. Pass a valid key."),
        ) is True


class TestIsQuotaError:
    """Verify _is_quota_error detects rate limit errors from both SDKs."""

    def test_detects_openai_rate_limit_error(self):
        """Detect openai.RateLimitError by type."""
        try:
            import openai
            mock_response = MagicMock()
            mock_response.status_code = 429
            mock_response.headers = {}
            error = openai.RateLimitError(
                message="Rate limit exceeded",
                response=mock_response,
                body=None,
            )
            assert _is_quota_error(error) is True
        except ImportError:
            pytest.skip("openai SDK not installed")

    def test_detects_anthropic_rate_limit_error(self):
        """Detect anthropic.RateLimitError by type."""
        try:
            import anthropic
            mock_response = MagicMock()
            mock_response.status_code = 429
            mock_response.headers = {}
            error = anthropic.RateLimitError(
                message="Rate limit exceeded",
                response=mock_response,
                body=None,
            )
            assert _is_quota_error(error) is True
        except (ImportError, TypeError):
            pytest.skip("anthropic SDK not installed or constructor incompatible")

    # The string-based arms require transport corroboration (see
    # test_transport_gated_classifiers.py), so message fixtures carry
    # a transport module root like a real SDK/httpx exception.
    class _TransportError(Exception):
        __module__ = "httpx"

    def test_detects_string_based_429(self):
        """Detect 429 status code in error message."""
        assert _is_quota_error(
            self._TransportError("Error 429: Too Many Requests")) is True

    def test_detects_string_based_quota_exceeded(self):
        """Detect 'quota exceeded' in error message."""
        assert _is_quota_error(self._TransportError(
            "quota exceeded for this billing period")) is True

    def test_detects_string_based_rate_limit(self):
        """Detect 'rate limit' in error message."""
        assert _is_quota_error(self._TransportError(
            "rate limit reached, try again later")) is True

    def test_detects_gemini_free_tier(self):
        """Detect Gemini-specific free tier quota error."""
        assert _is_quota_error(self._TransportError(
            "generate_content_free_tier limit hit")) is True

    def test_non_quota_error_returns_false(self):
        """Non-quota errors should return False."""
        assert _is_quota_error(Exception("Connection timeout")) is False
        assert _is_quota_error(ValueError("bad value")) is False


class TestSanitizeLogMessage:
    """Verify _sanitize_log_message redacts secrets from logs."""

    def test_redacts_openai_api_key(self):
        """OpenAI-style sk-* keys are redacted."""
        key = "sk-proj-" + "a" * 48
        result = _sanitize_log_message(f"Error with key {key}")
        assert key not in result
        assert "[REDACTED-API-KEY]" in result

    def test_redacts_anthropic_api_key(self):
        """Anthropic-style sk-ant-* keys are redacted."""
        key = "sk-" + "ant-api03-" + "b" * 48
        result = _sanitize_log_message(f"Auth failed: {key}")
        assert key not in result
        assert "[REDACTED-API-KEY]" in result

    def test_redacts_google_api_key(self):
        """Google-style AIza* keys are redacted."""
        key = "AIza" + "c" * 36
        result = _sanitize_log_message(f"Invalid key: {key}")
        assert key not in result
        assert "[REDACTED-API-KEY]" in result

    def test_redacts_bearer_token(self):
        """Bearer tokens in auth headers or SDK errors are redacted."""
        bearer = "Bearer " + "d" * 48
        result = _sanitize_log_message(f"Authorization failed for {bearer}")
        assert bearer not in result
        assert "Bearer [REDACTED]" in result

    def test_redacts_dotted_bearer_jwt(self):
        """JWT-shaped bearer values are fully redacted, not only the first segment."""
        bearer = "Bearer " + ".".join(["a" * 24, "b" * 24, "c" * 24])
        result = _sanitize_log_message(f"Authorization failed for {bearer}")
        assert bearer not in result
        assert "a" * 24 not in result
        assert "b" * 24 not in result
        assert "c" * 24 not in result
        assert "Bearer [REDACTED]" in result

    def test_redacts_lowercase_bearer_jwt(self):
        """HTTP auth scheme casing should not prevent bearer redaction."""
        bearer = "bearer " + ".".join(["a" * 24, "b" * 24, "c" * 24])
        result = _sanitize_log_message(f"Authorization failed for {bearer}")
        assert bearer not in result
        assert "b" * 24 not in result
        assert "Bearer [REDACTED]" in result

    def test_redacts_github_tokens(self):
        """GitHub tokens can appear in tool errors and should not be logged."""
        tokens = [
            "ghp_" + "e" * 36,
            "ghr_" + "e" * 36,
            "github_pat_" + "f" * 82,
        ]
        result = _sanitize_log_message("Tokens: " + " ".join(tokens))
        for token in tokens:
            assert token not in result
        assert result.count("[REDACTED-API-KEY]") == len(tokens)

    def test_redacts_aws_access_key_id(self):
        """AWS access key IDs are redacted from command/tool output."""
        key = "AKIA" + "IOSFODNN7EXAMPLE"
        result = _sanitize_log_message(f"AWS key leaked in trace: {key}")
        assert key not in result
        assert "[REDACTED-API-KEY]" in result

    def test_redacts_temporary_aws_access_key_id(self):
        """Temporary AWS ASIA access key IDs are redacted too."""
        key = "ASIA" + "IOSFODNN7EXAMPLE"
        result = _sanitize_log_message(f"temporary AWS key leaked in trace: {key}")
        assert key not in result
        assert "[REDACTED-API-KEY]" in result

    def test_preserves_boundary_length_non_tokens(self):
        """Values below secret length thresholds and outside secret-named
        assignments should not be redacted."""
        bearer = "Bearer " + "d" * 19
        message = f"Authorization failed for {bearer}"
        assert _sanitize_log_message(message) == message
        # A sub-threshold ghp_ value no longer sails through when it sits
        # in a `token=` assignment: the shared redact_secrets final pass
        # redacts BY FIELD NAME regardless of value shape. Redaction only
        # tightens here — pinned so a future reorder reconsiders it.
        github_token = "ghp_" + "e" * 35
        result = _sanitize_log_message(f"token={github_token}")
        assert github_token not in result
        # The same sub-threshold value WITHOUT assignment context stays.
        bare = _sanitize_log_message(f"saw {github_token} in trace")
        assert github_token in bare

    def test_preserves_non_key_content(self):
        """Non-key content should be preserved."""
        msg = "Connection timeout after 30s to api.openai.com"
        result = _sanitize_log_message(msg)
        assert result == msg

    def test_redacts_multiple_secret_types(self):
        """Multiple secret types in one message are all redacted."""
        openai_key = "sk-" + "a" * 48
        google_key = "AIza" + "b" * 36
        github_key = "gho_" + "c" * 36
        result = _sanitize_log_message(
            f"Tried {openai_key} then {google_key} then {github_key}"
        )
        assert openai_key not in result
        assert google_key not in result
        assert github_key not in result
        assert result.count("[REDACTED-API-KEY]") == 3

    def test_redacts_named_secret_assignments(self):
        """Key/value log lines for secret-looking fields redact the value."""
        values = [
            ("OPENAI_API_KEY", "oa-" + "g" * 38),
            ("AWS_SECRET_ACCESS_KEY", "h" * 40),
            ("SERVICE_TOKEN", "tok_" + "i" * 36),
            ("DATABASE_PASSWORD", "pw-" + "j" * 32),
        ]
        message = " ".join(f"{name}={value}" for name, value in values)
        result = _sanitize_log_message(message)
        for name, value in values:
            assert value not in result
            # The local pass tags [REDACTED-API-KEY]; the shared
            # redact_secrets final pass may collapse assignment-shaped
            # markers to its own [REDACTED]. Either way the field name
            # stays and the value is gone.
            assert f"{name}=[REDACTED" in result

    def test_redacts_quoted_json_secret_fields(self):
        """JSON-ish secret fields from SDK errors redact quoted values."""
        api_value = "api-" + "k" * 36
        session_value = "sess_" + "l" * 36
        result = _sanitize_log_message(
            f'{{"api_key": "{api_value}", "session_token": "{session_value}"}}'
        )
        assert api_value not in result
        assert session_value not in result
        # Marker may be the local [REDACTED-API-KEY] or collapsed to
        # the shared final pass's [REDACTED]; the field names survive.
        assert re.search(r'"api_key": "?\[REDACTED', result)
        assert re.search(r'"session_token": "?\[REDACTED', result)

    def test_redacts_basic_authorization_header(self):
        """Basic auth credentials in headers are redacted like bearer tokens."""
        credentials = "Basic " + "b" * 44 + "=="
        result = _sanitize_log_message(f"Authorization failed for {credentials}")
        assert credentials not in result
        assert "Basic [REDACTED]" in result

    def test_redacts_short_basic_authorization_with_flexible_whitespace(self):
        """Basic auth is sensitive by scheme, even when short or tab-separated."""
        short_basic = "Basic " + "dXNlcjpwYXNz"
        tab_basic = "Basic\t" + "b" * 24
        result = _sanitize_log_message(f"Headers: {short_basic} and {tab_basic}")
        assert short_basic not in result
        assert tab_basic not in result
        assert result.count("Basic [REDACTED]") == 2

    def test_preserves_basic_non_authorization_words(self):
        """Plain-English uses of basic should not be treated as credentials."""
        message = "basic error during basic setup"
        assert _sanitize_log_message(message) == message

    def test_redacts_short_and_punctuated_named_secret_values(self):
        """Explicit secret fields are redacted even when values are short or punctuated."""
        short_password = "short"
        punctuated_secret = "abc, def ghi"
        result = _sanitize_log_message(
            f'DATABASE_PASSWORD="{short_password}" CLIENT_SECRET="{punctuated_secret}"'
        )
        assert short_password not in result
        assert punctuated_secret not in result
        assert re.search(r'DATABASE_PASSWORD="?\[REDACTED', result)
        assert re.search(r'CLIENT_SECRET="?\[REDACTED', result)

    def test_preserves_llm_token_usage_metrics(self):
        """Usage counters named *_tokens are telemetry, not credentials."""
        message = "prompt_tokens=123456789012 completion_tokens=987654321098"
        assert _sanitize_log_message(message) == message

    def test_preserves_secret_metadata_fields(self):
        """Names merely CONTAINING secret vocabulary (no secret suffix)
        are metadata, not credentials — long realistic values included
        so the assertion doesn't ride the assignment RE's 8-char value
        floor."""
        message = (
            "SECRET_ROTATION_DAYS=90 PASSWORD_POLICY=strong-rotate-quarterly "
            "MAX_API_KEY_LENGTH=128128128"
        )
        assert _sanitize_log_message(message) == message

    def test_pagination_cursor_boundary(self):
        """Pagination cursors carry secret-SUFFIXED names (page_token,
        next_token), so the shared redactor's final pass redacts their
        values by NAME once they clear the 8-char floor. Pin both sides
        of that boundary: sub-floor values survive; a real-length
        cursor is redacted (the safe direction — the local pattern
        set's old cursor-preservation intent no longer holds above the
        floor, see the field-vocabulary comment in the source)."""
        short = "page_token=abc123 next_token=def456 IS_SECRET=false"
        assert _sanitize_log_message(short) == short
        out = _sanitize_log_message("page_token=CAESJDU1MGU4NDAw")
        assert "CAESJDU1MGU4NDAw" not in out
        assert out == "page_token=[REDACTED]"

    def test_redacts_private_key_blocks(self):
        """PEM private keys in multiline errors should never reach logs."""
        private_key = (
            "-----BEGIN "
            + "PRIVATE KEY-----\n"
            + "m" * 64
            + "\n-----END "
            + "PRIVATE KEY-----"
        )
        result = _sanitize_log_message(f"tool stderr:\n{private_key}\nfailed")
        assert private_key not in result
        assert "m" * 64 not in result
        assert "[REDACTED-PRIVATE-KEY]" in result

    def test_redacts_truncated_private_key_block(self):
        """Truncated PEM private key logs are redacted through message end."""
        private_key = "-----BEGIN " + "PRIVATE KEY-----\n" + "n" * 64
        result = _sanitize_log_message(f"tool stderr:\n{private_key}")
        assert private_key not in result
        assert "n" * 64 not in result
        assert "[REDACTED-PRIVATE-KEY]" in result



class TestBudgetChecking:
    """Verify budget checking works in LLMClient."""

    @patch("core.llm.config.detect_llm_availability")
    def test_check_budget_passes_under_limit(self, mock_detect):
        """Budget check passes when under limit."""
        mock_detect.return_value = MagicMock(
            external_llm=True, claude_code=False, llm_available=True
        )
        config = LLMConfig(
            primary_model=ModelConfig(
                provider="openai", model_name="gpt-5.2", api_key="sk-test"
            ),
            fallback_models=[],
            max_cost_per_scan=10.0,
            enable_cost_tracking=True,
        )
        client = LLMClient(config)
        client.total_cost = 5.0
        assert client._check_budget(estimated_cost=1.0) is True

    @patch("core.llm.config.detect_llm_availability")
    def test_check_budget_fails_over_limit(self, mock_detect):
        """Budget check fails when over limit."""
        mock_detect.return_value = MagicMock(
            external_llm=True, claude_code=False, llm_available=True
        )
        config = LLMConfig(
            primary_model=ModelConfig(
                provider="openai", model_name="gpt-5.2", api_key="sk-test"
            ),
            fallback_models=[],
            max_cost_per_scan=10.0,
            enable_cost_tracking=True,
        )
        client = LLMClient(config)
        client.total_cost = 9.5
        assert client._check_budget(estimated_cost=1.0) is False

    @patch("core.llm.config.detect_llm_availability")
    def test_check_budget_passes_when_tracking_disabled(self, mock_detect):
        """Budget check always passes when cost tracking is disabled."""
        mock_detect.return_value = MagicMock(
            external_llm=True, claude_code=False, llm_available=True
        )
        config = LLMConfig(
            primary_model=ModelConfig(
                provider="openai", model_name="gpt-5.2", api_key="sk-test"
            ),
            fallback_models=[],
            max_cost_per_scan=1.0,
            enable_cost_tracking=False,
        )
        client = LLMClient(config)
        client.total_cost = 999.0
        assert client._check_budget(estimated_cost=100.0) is True


class TestBudgetReservationConcurrency:
    """Atomic acquire-and-reserve closes the check-then-act race that
    let N concurrent callers each see (cost + estimate) < cap and pass,
    then collectively breach the cap as their actual costs landed.
    """

    def _client(self, cap: float):
        with patch("core.llm.config.detect_llm_availability") as mock_detect:
            mock_detect.return_value = MagicMock(
                external_llm=True, claude_code=False, llm_available=True
            )
            config = LLMConfig(
                primary_model=ModelConfig(
                    provider="openai", model_name="gpt-5.2", api_key="sk-test"
                ),
                fallback_models=[],
                max_cost_per_scan=cap,
                enable_cost_tracking=True,
            )
            return LLMClient(config)

    def test_acquire_atomically_pre_debits(self):
        # First acquire succeeds and pre-debits; second sees the
        # pre-debit reflected in total_cost.
        client = self._client(cap=1.0)
        assert client._acquire_budget(0.5) is True
        assert client.total_cost == 0.5
        assert client._acquire_budget(0.5) is True
        assert client.total_cost == 1.0
        # Third would breach the cap (1.0 + 0.5 > 1.0) → refused.
        assert client._acquire_budget(0.5) is False
        assert client.total_cost == 1.0  # no debit on refusal

    def test_release_undoes_pre_debit(self):
        client = self._client(cap=1.0)
        assert client._acquire_budget(0.5) is True
        client._release_budget(0.5)
        assert client.total_cost == 0.0

    def test_concurrent_acquires_respect_cap(self):
        # Four threads all try to acquire 0.40 each against a 1.0 cap.
        # Pre-fix (read-only _check_budget): all four would see
        # 0.0 + 0.40 < 1.0 and pass, total would later balloon to 1.60.
        # Post-fix: two succeed (total = 0.80), two refuse — cap held.
        import threading

        client = self._client(cap=1.0)
        barrier = threading.Barrier(4)
        results: list[bool] = []
        results_lock = threading.Lock()

        def attempt():
            # All four threads block at the barrier so the contention
            # is real, not just scheduled-serially-anyway.
            try:
                barrier.wait()
            except threading.BrokenBarrierError:
                return
            ok = client._acquire_budget(0.40)
            with results_lock:
                results.append(ok)

        threads = [threading.Thread(target=attempt) for _ in range(4)]
        with retiring_threads(threads, release=barrier.abort, timeout=5):
            for t in threads:
                t.start()
            for t in threads:
                t.join()

        successes = sum(1 for r in results if r)
        # Either 2 (the strict guarantee: 2 × 0.40 = 0.80 ≤ 1.0; the
        # third would push to 1.20 > 1.0 and is refused) acquires
        # land. Pre-fix this test would have had all 4 = True.
        assert successes == 2, (
            f"Expected exactly 2 acquires under cap=1.0 with 0.40 each, "
            f"got {successes} (results: {results})"
        )
        # Total reflects only the successful reservations.
        assert client.total_cost == 0.80, (
            f"total_cost should equal successful reservations only, "
            f"got {client.total_cost}"
        )

    def test_check_budget_remains_read_only(self):
        # Backwards-compat: ``_check_budget`` stays non-mutating so
        # existing call sites that use it as a fast-fail predicate
        # don't accidentally start reserving.
        client = self._client(cap=10.0)
        client.total_cost = 5.0
        assert client._check_budget(estimated_cost=1.0) is True
        assert client.total_cost == 5.0  # unchanged

    def test_tracking_disabled_acquire_is_noop(self):
        # When enable_cost_tracking=False, _acquire_budget must NOT
        # debit anything — total_cost should stay 0.0 across N calls.
        # Pre-fix the post-call reconcile (response.cost - reservation)
        # was running unconditionally, draining $0.10 per call when
        # the acquire was a no-op.
        with patch("core.llm.config.detect_llm_availability") as mock_detect:
            mock_detect.return_value = MagicMock(
                external_llm=True, claude_code=False, llm_available=True
            )
            config = LLMConfig(
                primary_model=ModelConfig(
                    provider="openai", model_name="gpt-5.2", api_key="sk-test"
                ),
                fallback_models=[],
                max_cost_per_scan=1.0,
                enable_cost_tracking=False,  # tracking OFF
            )
            client = LLMClient(config)
        # Acquire is a no-op when tracking is off.
        assert client._acquire_budget(0.10) is True
        assert client.total_cost == 0.0  # unchanged
        # Release is also a no-op.
        client._release_budget(0.10)
        assert client.total_cost == 0.0

    def test_cache_hit_does_not_reserve(self):
        # Cache hits short-circuit BEFORE the retry loop where
        # _acquire_budget lives, so they correctly don't consume
        # budget. Locks in that invariant against future refactors
        # that might move the cache check below the acquire point —
        # such a move would silently start charging cache hits.
        client = self._client(cap=1.0)
        client.total_cost = 0.95  # Almost at the cap.
        # Force a cache hit by stubbing the lookup. The fast-fail
        # _check_budget at the top of generate sees 0.95 + 0.10
        # (default estimate) = 1.05 > 1.0 and would normally
        # short-circuit — but cache hits don't even reach the loop
        # body's acquire, so we patch _check_budget too to isolate
        # the cache-path behaviour we're asserting.
        cached = LLMResponse(
            content="cached content", model="gpt-5.2", provider="openai",
            tokens_used=0, cost=0.0, finish_reason="cached")
        with patch.object(client, "_get_cached_response",
                          return_value=cached), \
             patch.object(client, "_check_budget", return_value=True):
            response = client.generate(prompt="anything")
        # Cache hit returned the cached content with cost=0.
        assert response.content == "cached content"
        assert response.cost == 0.0
        # CRITICAL: total_cost did not change. If a future refactor
        # moved the acquire above the cache check, this would
        # increase by _BUDGET_RESERVATION ($0.10).
        assert client.total_cost == 0.95


class TestSanitizeUsesSharedRedactor:
    """_sanitize_log_message guards the terminal give-up messages; it
    must also apply the shared redact_secrets pattern set so pattern
    additions there reach the highest-visibility message (the raised
    RuntimeError text that propagates into reports)."""

    def test_slack_token_redacted_via_shared_patterns(self):
        # A Slack token shape only the shared redactor knows.
        tok = "xoxb-123456789012-" + "a" * 24
        result = _sanitize_log_message(f"upstream said: {tok}")
        assert tok not in result
        assert "[REDACTED" in result

    def test_local_marker_preserved_for_api_keys(self):
        key = "sk-proj-" + "a" * 48
        result = _sanitize_log_message(f"Error with key {key}")
        assert key not in result
        assert "[REDACTED-API-KEY]" in result
