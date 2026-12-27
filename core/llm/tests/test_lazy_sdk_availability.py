"""Metadata discovery stays cheap; selected SDKs still undergo real imports."""
import os
from pathlib import Path
import subprocess
import sys

import pytest

from core.llm import detection
from core.testing.module_views import scoped_function_imports

ROOT = Path(__file__).resolve().parents[3]


def test_offline_resolution_does_not_import_unselected_sdks(tmp_path):
    script = r'''
import os, sys, importlib.abc
sys.path.insert(0, os.environ['RAPTOR_DIR'])
seen = []
class NoSDK(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname in {'openai', 'anthropic', 'google.genai', 'botocore'}:
            seen.append(fullname)
            raise ImportError('SDK import blocked by test')
sys.meta_path.insert(0, NoSDK())
from core.llm.config import _get_default_primary_model
_get_default_primary_model(offline=True)
assert seen == [], seen
'''
    env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'),
           'HOME': str(tmp_path), 'RAPTOR_DIR': str(ROOT),
           'PYTHONDONTWRITEBYTECODE': '1'}
    result = subprocess.run([sys.executable, '-I', '-c', script],
                            cwd=tmp_path, env=env, text=True,
                            capture_output=True, timeout=20)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize('flag,module', list(detection._SDK_IMPORTS.items()))
@pytest.mark.parametrize('available', [True, False])
def test_lazy_flags_validate_real_import_once(monkeypatch, flag, module, available):
    import importlib
    calls = []
    monkeypatch.setattr(detection, '_SDK_AVAILABILITY', {})
    monkeypatch.delitem(vars(detection), flag, raising=False)

    def probe(name):
        assert name == module
        calls.append(name)
        if not available:
            raise ImportError('broken SDK installation')
        return object()

    with (
        scoped_function_imports(detection, ('_sdk_available',),
                                {'importlib': importlib}) as imports,
        pytest.MonkeyPatch.context() as scope,
    ):
        scope.setattr(imports.importlib, 'import_module', probe)
        assert getattr(detection, flag) is available
        assert getattr(detection, flag) is available
        assert calls == [module]
        monkeypatch.setitem(vars(detection), flag, not available)
        assert detection._sdk_available(flag) is (not available)
        assert calls == [module]


def test_missing_selected_sdk_is_not_advertised(monkeypatch):
    import importlib
    from core.llm import config
    monkeypatch.setenv('OPENAI_API_KEY', 'test-only-key')
    monkeypatch.setattr(detection, '_SDK_AVAILABILITY', {})
    monkeypatch.delitem(vars(detection), 'OPENAI_SDK_AVAILABLE', raising=False)

    def missing(name):
        assert name == 'openai'
        raise ImportError('broken SDK installation')

    with (
        scoped_function_imports(detection, ('_sdk_available',),
                                {'importlib': importlib}) as imports,
        pytest.MonkeyPatch.context() as scope,
    ):
        scope.setattr(imports.importlib, 'import_module', missing)
        scope.setattr(config, '_sdk_available', detection._sdk_available)
        assert config._build_openai_compat_config('openai') is None
        assert config.OPENAI_SDK_AVAILABLE is False


def test_availability_names_remain_discoverable_without_sdk_probes(monkeypatch):
    from core.llm import config
    monkeypatch.setattr(detection, '_SDK_AVAILABILITY', {})
    assert set(detection._SDK_IMPORTS) <= set(dir(detection))
    assert set(detection._SDK_IMPORTS) <= set(detection.__all__)
    assert 'OPENAI_SDK_AVAILABLE' in dir(config)
    assert 'OPENAI_SDK_AVAILABLE' in config.__all__
    assert detection._SDK_AVAILABILITY == {}


@pytest.mark.parametrize('case', [
    'idle', 'present', 'missing', 'runtime', 'timeout', 'base', 'override',
])
def test_lazy_instructor_feature_and_export_contract(tmp_path, case):
    script = r'''
import os, sys, importlib.abc
from types import ModuleType
sys.path.insert(0, os.environ['RAPTOR_DIR'])
case = os.environ['INSTRUCTOR_CASE']
seen = []
errors = {'missing': ImportError, 'runtime': RuntimeError,
          'timeout': TimeoutError, 'base': BaseException}
class NoInstructor(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname == 'instructor':
            seen.append(fullname)
            raise errors.get(case, ImportError)('blocked optional SDK')
sys.meta_path.insert(0, NoInstructor())
from core.llm import providers
assert seen == []
assert 'instructor' not in sys.modules
assert 'INSTRUCTOR_AVAILABLE' not in vars(providers)
assert 'INSTRUCTOR_AVAILABLE' in dir(providers)
assert '__all__' in dir(providers)
if case == 'idle':
    assert seen == []
elif case == 'override':
    module = ModuleType('instructor')
    sys.modules['instructor'] = module
    providers.INSTRUCTOR_AVAILABLE = False
    provider = object.__new__(providers.OpenAICompatibleProvider)
    provider._init_instructor(lambda: seen.append('factory'))
    assert provider.instructor_client is None
    assert seen == []
    assert providers.instructor is module
    providers.extra_public_name_after_definition = object()
    names = providers.__all__
    assert type(names) is list
    assert names.count('instructor') == 1
    assert names.count('INSTRUCTOR_AVAILABLE') == 1
    assert names.index('instructor') + 1 == names.index('INSTRUCTOR_AVAILABLE')
    assert names.index('INSTRUCTOR_AVAILABLE') + 1 == names.index('LLMResponse')
    assert 'extra_public_name_after_definition' not in names
    assert providers.INSTRUCTOR_AVAILABLE is False
    assert seen == []
elif case == 'present':
    module = ModuleType('instructor')
    sys.modules['instructor'] = module
    marker = object()
    provider = object.__new__(providers.OpenAICompatibleProvider)
    provider._init_instructor(lambda: marker)
    assert provider.instructor_client is marker
    assert providers.INSTRUCTOR_AVAILABLE is True
    assert providers.instructor is module
    assert providers._instructor_available() is True
    assert seen == []
elif case == 'missing':
    provider = object.__new__(providers.OpenAICompatibleProvider)
    provider._init_instructor(lambda: seen.append('factory'))
    assert provider.instructor_client is None
    assert providers.INSTRUCTOR_AVAILABLE is False
    assert providers._instructor_available() is False
    assert seen == ['instructor']
    names = providers.__all__
    assert 'INSTRUCTOR_AVAILABLE' in names
    assert 'instructor' not in names
    assert seen == ['instructor', 'instructor']
    try:
        providers.instructor
    except AttributeError as error:
        assert isinstance(error.__cause__, ImportError)
    else:
        raise AssertionError('missing module must remain absent')
else:
    provider = object.__new__(providers.OpenAICompatibleProvider)
    try:
        provider._init_instructor(lambda: seen.append('factory'))
    except errors[case] as error:
        assert str(error) == 'blocked optional SDK'
    else:
        raise AssertionError('optional SDK fault did not propagate')
    assert seen == ['instructor']
    assert 'INSTRUCTOR_AVAILABLE' not in vars(providers)
    assert 'instructor' not in vars(providers)
'''
    # Preserve the actual admitted parent cache under -I; PYTHON* env
    # variables cannot configure isolated children. Only an unprofiled
    # parent with no prefix uses this test's own temporary cache.
    cache_prefix = sys.pycache_prefix
    if cache_prefix is None:
        cache_prefix = str(tmp_path / 'pycache')
    env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'),
           'HOME': str(tmp_path), 'RAPTOR_DIR': str(ROOT), 'INSTRUCTOR_CASE': case}
    result = subprocess.run([sys.executable, '-I', '-X', 'pycache_prefix=' + cache_prefix, '-c', script],
                            cwd=tmp_path, env=env, text=True,
                            capture_output=True, timeout=20)
    assert result.returncode == 0, result.stderr
