"""Gemini availability is demanded explicitly without changing provider policy."""
import os
from pathlib import Path
import subprocess
import sys
import textwrap

import pytest


def test_original_provider_import_defers_gemini_probe_until_public_demand():
    # A fresh interpreter exercises the real module import, not a copied module
    # or a provider stand-in.  The observer delegates every actual probe.
    source = Path(__file__).resolve().parents[3]
    script = textwrap.dedent('''
        import core.llm.detection as detection
        original = detection._sdk_available
        requests = []
        def observed(name):
            requests.append(name)
            return original(name)
        detection._sdk_available = observed
        import core.llm.providers as providers
        assert 'GENAI_SDK_AVAILABLE' not in requests, 'provider import probed Gemini before provider demand'
        assert 'GENAI_SDK_AVAILABLE' in dir(providers)
        from core.llm.providers import GENAI_SDK_AVAILABLE
        assert type(GENAI_SDK_AVAILABLE) is bool
        assert requests.count('GENAI_SDK_AVAILABLE') == 1
        assert providers.GENAI_SDK_AVAILABLE is GENAI_SDK_AVAILABLE
        assert 'GENAI_SDK_AVAILABLE' in providers.__all__
        public = {}
        exec('from core.llm.providers import *', public)
        assert public['GENAI_SDK_AVAILABLE'] is GENAI_SDK_AVAILABLE
        assert public['LLMResponse'] is providers.LLMResponse
        assert public['GeminiProvider'] is providers.GeminiProvider
        assert requests.count('GENAI_SDK_AVAILABLE') == 1
        try:
            providers.__an_unknown_public_attribute__
        except AttributeError:
            pass
        else:
            raise AssertionError('unknown provider attribute acquired authority')
    ''')
    env = dict(os.environ)
    env['PYTHONPATH'] = os.pathsep.join([str(source), *sys.path])
    result = subprocess.run([sys.executable, '-c', script], cwd=source, env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, timeout=60, check=False)
    assert result.returncode == 0, result.stderr


def test_false_override_preserves_actual_constructor_and_factory_refusal(monkeypatch):
    from core.llm import providers
    from core.llm.config import ModelConfig

    config = ModelConfig(provider='gemini', model_name='gemini-2.5-pro', api_key='test-only')
    with monkeypatch.context() as patch:
        patch.setattr(providers, 'GENAI_SDK_AVAILABLE', False)
        patch.setattr(providers, 'OPENAI_SDK_AVAILABLE', False)
        with pytest.raises(RuntimeError, match='^google-genai SDK not installed: pip install google-genai$'):
            providers.GeminiProvider(config)
        with pytest.raises(RuntimeError, match=r'^Gemini provider requires: pip install google-genai \(or\) pip install openai$'):
            providers.create_provider(config)
        from core.llm.providers import GENAI_SDK_AVAILABLE
        assert GENAI_SDK_AVAILABLE is False


def test_explicit_module_override_remains_the_public_module_identity(monkeypatch):
    from core.llm import providers
    import core.llm.detection as detection

    # Reuse the actual SDK module only if the canonical detector admits it.
    # This control never constructs an SDK client or substitutes a backend.
    available = detection._sdk_available('GENAI_SDK_AVAILABLE')
    if not available:
        with pytest.raises(AttributeError):
            getattr(providers, '_genai_module')
        return
    from google import genai
    with monkeypatch.context() as patch:
        patch.setattr(providers, '_genai_module', genai, raising=False)
        assert providers._genai_module is genai
