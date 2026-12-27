"""Selected resolver AST controls with local SDK DATA, never backend authority."""
import ast
import builtins
from pathlib import Path
from types import SimpleNamespace
import threading

import pytest

ROOT = Path(__file__).resolve().parents[3]
FLAGS = ('ANTHROPIC_SDK_AVAILABLE', 'OPENAI_SDK_AVAILABLE')


def _project(kind, *, known=None, overrides=None, failure=None):
    path = ROOT / 'core/llm' / (kind + '.py')
    tree = ast.parse(path.read_text())
    functions = ({'_canonical_sdk_available', '_provider_sdk_available',
                  '_provider_sdk_object', '_provider_compat_alias', '__getattr__', '__dir__'}
                 if kind == 'providers' else
                 {'_client_sdk_for_use', '_client_sdk_available', '__getattr__', '__dir__',
                  '_is_auth_error', '_is_quota_error'})
    assignments = ({'_SDK_UNRESOLVED', '_SDK_CANONICAL', '_SDK_IMPORT_NAMES', '_SDK_DEMAND_LOCK',
                    '_SDK_PUBLIC_EXPORT_POSITION', '_SDK_PROVIDER_CLASSES'} if kind == 'providers' else
                   {'_CLIENT_SDK_IMPORTS', '_CLIENT_SDK_LOCK'})
    selected = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in functions:
            selected.append(node)
        elif isinstance(node, ast.Assign) and any(
                isinstance(target, ast.Name) and target.id in assignments for target in node.targets):
            selected.append(node)
    calls = []
    auth = type('AuthenticationError', (Exception,), {})
    quota = type('RateLimitError', (Exception,), {})
    modules = {name: SimpleNamespace(OpenAI=object(), AuthenticationError=auth, RateLimitError=quota)
               for name in ('openai', 'anthropic')}
    logs = []

    def real_probe(name):
        calls.append(name)
        if failure is not None:
            raise failure
        return modules[name]

    def import_for_control(name, globals=None, locals=None, fromlist=(), level=0):
        if name == 'importlib':
            return SimpleNamespace(import_module=real_probe)
        if name in modules:
            calls.append(name)
            if failure is not None:
                raise failure
            return modules[name]
        raise AssertionError('unexpected dependency in selected resolver control: ' + name)

    detector = SimpleNamespace(_SDK_AVAILABILITY={},
        _SDK_IMPORTS=dict(zip(FLAGS, ('anthropic', 'openai'))),
        logger=SimpleNamespace(debug=lambda *args: logs.append(args)))
    for name, value in (known or {}).items():
        detector._SDK_AVAILABILITY[name] = value
    for name, value in (overrides or {}).items():
        setattr(detector, name, value)
    namespace = {'__name__': 'core.llm.' + kind,
        '__builtins__': dict(vars(builtins), __import__=import_for_control),
        'threading': threading, '_sdk_detection': detector,
        '_client_log': detector.logger,
        'AnthropicProvider': type('AnthropicProvider', (), {}),
        'OpenAICompatibleProvider': type('OpenAICompatibleProvider', (), {}),
        '_instructor_typed_causes': lambda error: None}
    exec(compile(ast.Module(body=selected, type_ignores=[]), str(path), 'exec'), namespace)
    return namespace, calls, modules, detector, logs


@pytest.mark.parametrize('kind', ['providers', 'client'])
def test_resolver_definition_does_not_probe_sdks(kind):
    _, calls, _, _, _ = _project(kind)
    assert calls == []


@pytest.mark.parametrize('override', [False, None])
def test_public_override_does_not_select_compatibility_aliases(override):
    ns, calls, _, _, _ = _project('providers')
    for flag in FLAGS:
        ns[flag] = override
        assert ns['_provider_sdk_available'](flag) is override
    assert calls == []
    assert ns['_provider_compat_alias']('ClaudeProvider') is ns['AnthropicProvider']
    assert ns['_provider_compat_alias']('OpenAIProvider') is ns['OpenAICompatibleProvider']
    assert ns['_provider_compat_alias']('OllamaProvider') is ns['OpenAICompatibleProvider']
    assert calls == ['anthropic', 'openai']
    assert all(ns[flag] is override for flag in FLAGS)


@pytest.mark.parametrize('known', [False, None])
def test_known_canonical_unavailability_keeps_distinct_stable_dummy_aliases(known):
    ns, calls, _, detector, _ = _project('providers', known={flag: known for flag in FLAGS})
    detector._SDK_AVAILABILITY.update({flag: True for flag in FLAGS})
    ns['OPENAI_SDK_AVAILABLE'] = True
    first = ns['_provider_compat_alias']('OpenAIProvider')
    second = ns['_provider_compat_alias']('OllamaProvider')
    assert first is ns['_provider_compat_alias']('OpenAIProvider')
    assert first is not second and first is not ns['OpenAICompatibleProvider']
    assert first.__name__ == 'OpenAIProvider' and first.__module__ == ns['__name__']
    assert calls == []


@pytest.mark.parametrize('override', [False, None])
def test_client_false_or_none_override_never_probes(override):
    ns, calls, _, _, _ = _project('client')
    for flag in ('_OPENAI_AVAILABLE', '_ANTHROPIC_AVAILABLE'):
        ns[flag] = override
        assert ns['_client_sdk_available'](flag) is override
    assert calls == []


def test_client_typed_checks_use_actual_selected_sdk_exception_types():
    ns, calls, modules, _, _ = _project('client')
    assert ns['_is_auth_error'](modules['openai'].AuthenticationError()) is True
    assert ns['_is_quota_error'](modules['openai'].RateLimitError()) is True
    assert calls == ['openai']
    assert ns['__getattr__']('_openai_module') is modules['openai']


@pytest.mark.parametrize('kind', ['providers', 'client'])
def test_only_importerror_becomes_unavailable(kind):
    ns, calls, _, _, logs = _project(kind, failure=ImportError('missing selected SDK'))
    flag = 'OPENAI_SDK_AVAILABLE' if kind == 'providers' else '_OPENAI_AVAILABLE'
    helper = '_canonical_sdk_available' if kind == 'providers' else '_client_sdk_available'
    assert ns[helper](flag) is False
    assert ns[helper](flag) is False
    assert calls == ['openai'] and len(logs) == 1


@pytest.mark.parametrize('kind', ['providers', 'client'])
@pytest.mark.parametrize('error', [TimeoutError('protected import timeout'), BaseException('protected stop')])
def test_other_import_faults_propagate_without_false_cache(kind, error):
    ns, _, _, _, _ = _project(kind, failure=error)
    flag = 'OPENAI_SDK_AVAILABLE' if kind == 'providers' else '_OPENAI_AVAILABLE'
    helper = '_canonical_sdk_available' if kind == 'providers' else '_client_sdk_available'
    with pytest.raises(type(error)) as caught:
        ns[helper](flag)
    assert caught.value is error
    if kind == 'providers':
        assert ns['_SDK_CANONICAL'][flag] is ns['_SDK_UNRESOLVED']
    else:
        assert flag not in ns


def test_conditional_exports_keep_original_positions_and_public_overrides():
    ns, _, modules, _, _ = _project('providers')
    ns['_PUBLIC_EXPORTS'] = ['prefix', 'LLMResponse', 'StructuredResponse', 'create_provider']
    ns['_SDK_PUBLIC_EXPORT_POSITION'] = 1
    ns['OPENAI_SDK_AVAILABLE'] = None
    ns['ANTHROPIC_SDK_AVAILABLE'] = False
    instructor = object()
    ns['_instructor_available'] = lambda: True

    def instructor_for_use():
        ns['instructor'] = instructor
        return instructor

    ns['_instructor_for_use'] = instructor_for_use
    ns['later_injected_name'] = object()
    names = ns['__getattr__']('__all__')
    assert names == ['prefix', 'ANTHROPIC_SDK_AVAILABLE', 'OPENAI_SDK_AVAILABLE',
        'OpenAI', 'anthropic', 'instructor', 'INSTRUCTOR_AVAILABLE', 'LLMResponse',
        'StructuredResponse', 'create_provider', 'ClaudeProvider', 'OpenAIProvider',
        'OllamaProvider', 'GENAI_SDK_AVAILABLE']
    assert ns['OpenAI'] is modules['openai'].OpenAI
    assert ns['anthropic'] is modules['anthropic']
    assert ns['OPENAI_SDK_AVAILABLE'] is None and ns['ANTHROPIC_SDK_AVAILABLE'] is False


@pytest.mark.parametrize('override', [False, None])
def test_known_detector_override_wins_over_cached_true_at_definition(override):
    ns, calls, _, detector, _ = _project('providers',
        known={flag: True for flag in FLAGS}, overrides={flag: override for flag in FLAGS})
    for flag in FLAGS:
        setattr(detector, flag, True)
        assert ns['_canonical_sdk_available'](flag) is override
    assert calls == []


def test_missing_sdk_conditional_names_stay_absent_from_explicit_exports():
    ns, calls, _, _, _ = _project('providers', known={flag: False for flag in FLAGS})
    ns['_PUBLIC_EXPORTS'] = ['prefix', 'LLMResponse']
    ns['_SDK_PUBLIC_EXPORT_POSITION'] = 1
    ns['_instructor_available'] = lambda: False

    def missing_instructor():
        raise ImportError('instructor absent')

    ns['_instructor_for_use'] = missing_instructor
    names = ns['__getattr__']('__all__')
    assert names == ['prefix', 'ANTHROPIC_SDK_AVAILABLE', 'OPENAI_SDK_AVAILABLE',
        'INSTRUCTOR_AVAILABLE', 'LLMResponse', 'ClaudeProvider', 'OpenAIProvider',
        'OllamaProvider', 'GENAI_SDK_AVAILABLE']
    with pytest.raises(AttributeError):
        ns['__getattr__']('OpenAI')
    assert calls == []



def test_true_public_override_does_not_invent_an_absent_original_sdk_binding():
    ns, calls, _, _, _ = _project('providers', known={flag: False for flag in FLAGS})
    ns['OPENAI_SDK_AVAILABLE'] = True
    with pytest.raises(NameError):
        ns['_provider_sdk_object']('OpenAI')
    assert calls == []


@pytest.mark.parametrize('case', ['idle', 'aliases', 'exports', 'rebinding', 'missing', 'timeout', 'base'])
def test_real_sdk_demand_module_contract(tmp_path, case):
    import os
    import subprocess
    import sys

    script = r'''
import os, sys, importlib.abc, importlib.util
from pathlib import Path
sys.path.insert(0, os.environ['RAPTOR_DIR'])
case = os.environ['SDK_DEMAND_CASE']
seen = []
optional = {'openai', 'anthropic', 'instructor', 'google', 'google.genai', 'botocore'}
stop = {'missing': ImportError, 'timeout': TimeoutError, 'base': BaseException}.get(case)
stop = stop('optional SDK fault') if stop else None
class OptionalLoader(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    def find_spec(self, fullname, path=None, target=None):
        if fullname in optional:
            seen.append(fullname)
            if fullname == 'openai' and stop is not None:
                raise stop
            return importlib.util.spec_from_loader(fullname, self, is_package=fullname == 'google')
    def create_module(self, spec):
        return None
    def exec_module(self, module):
        if module.__name__ == 'openai':
            module.OpenAI = type('OpenAI', (), {})
        if module.__name__ in {'openai', 'anthropic'}:
            module.AuthenticationError = type('AuthenticationError', (Exception,), {})
            module.RateLimitError = type('RateLimitError', (Exception,), {})
sys.meta_path.insert(0, OptionalLoader())
from core.llm import providers
from core.llm import client
root = Path(os.environ['RAPTOR_DIR']).resolve()
assert Path(providers.__file__).resolve() == root / 'core/llm/providers.py'
assert Path(client.__file__).resolve() == root / 'core/llm/client.py'
assert seen == [], seen
assert 'OPENAI_SDK_AVAILABLE' not in vars(providers)
assert 'ANTHROPIC_SDK_AVAILABLE' not in vars(providers)
assert '_OPENAI_AVAILABLE' not in vars(client)
assert '_ANTHROPIC_AVAILABLE' not in vars(client)
if case == 'idle':
    assert not (optional & set(sys.modules))
elif case in {'aliases', 'exports', 'rebinding'}:
    original_anthropic = providers.AnthropicProvider
    original_openai = providers.OpenAICompatibleProvider
    if case == 'rebinding':
        providers.AnthropicProvider = type('ReplacementAnthropicProvider', (), {})
        providers.OpenAICompatibleProvider = type('ReplacementOpenAIProvider', (), {})
    providers.OPENAI_SDK_AVAILABLE = None
    providers.ANTHROPIC_SDK_AVAILABLE = False
    assert providers._provider_sdk_available('OPENAI_SDK_AVAILABLE') is None
    assert providers._provider_sdk_available('ANTHROPIC_SDK_AVAILABLE') is False
    assert seen == []
    assert providers.ClaudeProvider is original_anthropic
    assert providers.OpenAIProvider is original_openai
    assert providers.OllamaProvider is original_openai
    if case == 'rebinding':
        assert providers.AnthropicProvider is not original_anthropic
        assert providers.OpenAICompatibleProvider is not original_openai
        assert providers.ClaudeProvider is not providers.AnthropicProvider
        assert providers.OpenAIProvider is not providers.OpenAICompatibleProvider
    assert seen == ['anthropic', 'openai'], seen
    assert providers.OPENAI_SDK_AVAILABLE is None
    assert providers.ANTHROPIC_SDK_AVAILABLE is False
    client._OPENAI_AVAILABLE = None
    client._ANTHROPIC_AVAILABLE = False
    assert client._client_sdk_available('_OPENAI_AVAILABLE') is None
    assert client._client_sdk_available('_ANTHROPIC_AVAILABLE') is False
    if case == 'exports':
        providers.extra_public_name_after_definition = object()
        names = providers.__all__
        start = providers._SDK_PUBLIC_EXPORT_POSITION
        assert names[start:start + 4] == ['ANTHROPIC_SDK_AVAILABLE', 'OPENAI_SDK_AVAILABLE', 'OpenAI', 'anthropic']
        assert names[-4:] == ['ClaudeProvider', 'OpenAIProvider', 'OllamaProvider', 'GENAI_SDK_AVAILABLE']
        assert names.index('instructor') + 1 == names.index('INSTRUCTOR_AVAILABLE')
        assert names.index('INSTRUCTOR_AVAILABLE') + 1 == names.index('LLMResponse')
        assert 'extra_public_name_after_definition' not in names
        assert all(names.count(name) == 1 for name in names)
        exported = {}
        exec('from core.llm.providers import *', exported)
        assert exported['ClaudeProvider'] is providers.AnthropicProvider
        assert exported['OpenAIProvider'] is providers.OpenAICompatibleProvider
        assert exported['OllamaProvider'] is providers.OpenAICompatibleProvider
        assert exported['OpenAI'] is sys.modules['openai'].OpenAI
        assert exported['anthropic'] is sys.modules['anthropic']
        assert exported['OPENAI_SDK_AVAILABLE'] is None
        assert exported['ANTHROPIC_SDK_AVAILABLE'] is False
        assert Path(providers.__file__).resolve() == root / 'core/llm/providers.py'
        assert Path(client.__file__).resolve() == root / 'core/llm/client.py'
else:
    if case == 'missing':
        assert providers.OPENAI_SDK_AVAILABLE is False
        assert providers.OPENAI_SDK_AVAILABLE is False
        assert providers.OpenAIProvider is not providers.OpenAICompatibleProvider
        assert providers.OpenAIProvider is providers.OpenAIProvider
        try:
            providers.OpenAI
        except AttributeError:
            pass
        else:
            raise AssertionError('missing original SDK class must remain absent')
        assert client._OPENAI_AVAILABLE is False
        assert client._OPENAI_AVAILABLE is False
        assert seen == ['openai', 'openai'], seen
    else:
        try:
            providers.OPENAI_SDK_AVAILABLE
        except type(stop) as error:
            assert error is stop
        else:
            raise AssertionError('protected provider import fault suppressed')
        assert 'OPENAI_SDK_AVAILABLE' not in vars(providers)
        assert providers._SDK_CANONICAL['OPENAI_SDK_AVAILABLE'] is providers._SDK_UNRESOLVED
        try:
            client._OPENAI_AVAILABLE
        except type(stop) as error:
            assert error is stop
        else:
            raise AssertionError('protected client import fault suppressed')
        assert '_OPENAI_AVAILABLE' not in vars(client)
        assert seen == ['openai', 'openai'], seen
'''
    # The normal profile supplies its admitted prefix through the actual
    # parent interpreter. -I ignores PYTHON* environment variables. Only an
    # ordinary unprofiled parent with no prefix allocates an owned local cache.
    cache_prefix = sys.pycache_prefix
    if cache_prefix is None:
        cache_prefix = str(tmp_path / 'pycache')
    env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'),
           'HOME': str(tmp_path), 'RAPTOR_DIR': str(ROOT), 'SDK_DEMAND_CASE': case}
    result = subprocess.run([sys.executable, '-I', '-X', 'pycache_prefix=' + cache_prefix, '-c', script],
                            cwd=tmp_path, env=env, text=True,
                            capture_output=True, timeout=20)
    assert result.returncode == 0, result.stderr



def test_data_projection_uses_definition_class_snapshot_after_public_rebinding():
    ns, calls, _, _, _ = _project('providers', known={flag: True for flag in FLAGS})
    captured = ns['_SDK_PROVIDER_CLASSES']
    assert tuple(captured) == ('ClaudeProvider', 'OpenAIProvider', 'OllamaProvider')
    assert captured['ClaudeProvider'] is ns['AnthropicProvider']
    assert captured['OpenAIProvider'] is captured['OllamaProvider'] is ns['OpenAICompatibleProvider']
    ns['AnthropicProvider'] = type('ReplacementAnthropicProvider', (), {})
    ns['OpenAICompatibleProvider'] = type('ReplacementOpenAIProvider', (), {})
    for alias in captured:
        assert ns['_provider_compat_alias'](alias) is captured[alias]
    assert calls == []
