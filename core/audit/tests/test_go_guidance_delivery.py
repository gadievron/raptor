"""Capture real review messages without a provider or a model-quality claim."""
from pathlib import Path
from types import SimpleNamespace

import pytest

from core.audit.context import _STATIC_PATTERN_TEXT
from core.audit.llm_review import make_review_fn
from core.audit.orchestrator import OrchestratorConfig


class CapturingClient:
    def __init__(self, caching):
        self.caching = caching
        self.calls = []

    def supports_prompt_caching_for(self):
        return self.caching

    def generate_structured(self, prompt, schema, **kwargs):
        self.calls.append((prompt, schema, kwargs))
        return SimpleNamespace(
            result={"status": "suspicious", "body": "Owned message capture only."},
            cost=0, model="owned-message-capture", input_tokens=1,
            output_tokens=1, cache_read_tokens=0, cache_write_tokens=0,
        )


@pytest.mark.parametrize("caching", [False, True])
@pytest.mark.parametrize("language", ["go", "python", "c"])
@pytest.mark.parametrize("budget", [128, 16000])
def test_review_delivers_language_guidance_without_losing_source(caching, language, budget):
    sources = {"go": "func work(n int64) int32 { return int32(n) }",
               "python": "def work(n): return n",
               "c": "int work(int n) { return n; }"}
    source = sources[language]
    ctx = {"file": "owned." + {"go": "go", "python": "py", "c": "c"}[language],
           "language": language, "function": "work", "source": source,
           "line_start": 1, "line_end": 1, "triage_token_budget": budget}
    client = CapturingClient(caching)
    review = make_review_fn(client)
    review(ctx, OrchestratorConfig(target_path=Path("."), out_dir=None))
    assert len(client.calls) == 1
    user, _, kwargs = client.calls[0]
    system = kwargs["system_prompt"]
    assert source in user and ctx["source"] == source
    guides = (("go_bug_patterns", "go", "Go code only"),
              ("go_exemplars", "go", "Go code only"),
              ("python_exemplars", "python", "Python code only"))
    for key, applicable_language, label in guides:
        guide = _STATIC_PATTERN_TEXT[key]
        if caching:
            assert guide in system and guide not in user
            assert f"[{label}]" in system
        else:
            assert guide not in system
            if language != applicable_language:
                assert guide not in user
            elif budget == 16000:
                assert guide in user
            # A small user budget may elide optional guidance. Source is mandatory.


@pytest.mark.parametrize("caching", [False, True])
@pytest.mark.parametrize("crypto_adjacent", [False, True])
@pytest.mark.parametrize("budget", [128, 16000])
def test_allocation_guide_reaches_only_its_applicable_user_context(caching, crypto_adjacent, budget, tmp_path):
    source = "void *work(size_t n) { void *p = malloc(n); if (p) memset(p, 0, n); return p; }"
    relative = "crypto/owned_cipher.c" if crypto_adjacent else "lib/owned_buffer.c"
    target = tmp_path / relative
    target.parent.mkdir(parents=True)
    target.write_text(source)
    ctx = {"file": relative, "target_path": str(tmp_path),
           "language": "c", "function": "work", "source": source,
           "line_start": 1, "line_end": 1, "triage_token_budget": budget}
    client = CapturingClient(caching)
    make_review_fn(client)(ctx, OrchestratorConfig(target_path=tmp_path, out_dir=None))
    assert len(client.calls) == 1
    user, _, kwargs = client.calls[0]
    system = kwargs["system_prompt"]
    guide = _STATIC_PATTERN_TEXT["crypto_exemplars"]
    assert source in user and ctx["source"] == source
    if caching:
        assert guide in system and guide not in user
        assert "[C/C++ crypto-adjacent files only]" in system
    else:
        assert guide not in system
        if not crypto_adjacent:
            assert guide not in user
        elif budget == 16000:
            assert guide in user


@pytest.mark.parametrize("caching", [False, True])
@pytest.mark.parametrize("no_alert_indicator", [False, True])
@pytest.mark.parametrize("budget", [128, 16000])
def test_no_alert_context_stays_per_review_and_preserves_source(caching, no_alert_indicator, budget):
    source = "int work(int n) { return n; }"
    ctx = {"file": "owned.c", "language": "c", "function": "work", "source": source,
           "line_start": 1, "line_end": 1, "triage_token_budget": budget,
           "codeql_no_alerts": no_alert_indicator}
    client = CapturingClient(caching)
    make_review_fn(client)(ctx, OrchestratorConfig(target_path=Path("."), out_dir=None))
    assert len(client.calls) == 1
    user, _, kwargs = client.calls[0]
    title = "### CodeQL no-alert context"
    assert source in user and ctx["source"] == source
    assert title not in kwargs["system_prompt"]
    if not no_alert_indicator:
        assert title not in user
    elif budget == 16000:
        assert title in user
