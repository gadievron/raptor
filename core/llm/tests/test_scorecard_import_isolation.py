"""Real scorecard fixture owners cover loaded, future and reloaded clients."""
import os
from pathlib import Path
import subprocess
import sys
import textwrap

import pytest
from core.llm.tests import conftest as fixture_module


def _owner():
    owner = fixture_module._isolate_scorecard.__wrapped__()
    next(owner)
    return owner


def test_existing_real_client_owner_restores_the_prior_method():
    from core.llm.client import LLMClient

    previous = LLMClient.flush_usage_to_scorecard
    owner = _owner()
    try:
        assert LLMClient.flush_usage_to_scorecard is not previous
        client = LLMClient.__new__(LLMClient)
        assert client.flush_usage_to_scorecard(emit_summary=False) is None
    finally:
        owner.close()
    assert LLMClient.flush_usage_to_scorecard is previous


def test_owner_retirement_preserves_primary_exception_and_foreign_finder():
    from core.llm.client import LLMClient

    class PrimaryError(Exception):
        pass

    class ForeignFinder:
        def find_spec(self, fullname, path=None, target=None):
            return None

    previous = LLMClient.flush_usage_to_scorecard
    foreign = ForeignFinder()
    owner = _owner()
    sys.meta_path.append(foreign)
    primary = PrimaryError('owned body failure')
    try:
        with pytest.raises(PrimaryError) as caught:
            owner.throw(primary)
        assert caught.value is primary
        assert LLMClient.flush_usage_to_scorecard is previous
        assert any(entry is foreign for entry in sys.meta_path)
        assert not any(type(entry).__qualname__.startswith('_isolate_scorecard.<locals>.OwnerFinder')
                       and entry is not foreign and getattr(entry, 'active', False) is False
                       for entry in sys.meta_path)
    finally:
        owner.close()
        sys.meta_path[:] = [entry for entry in sys.meta_path if entry is not foreign]


def test_cold_real_import_nested_owners_reload_and_loader_metadata():
    source = Path(fixture_module.__file__).resolve().parents[3]
    script = textwrap.dedent('''
        import importlib
        from importlib.machinery import PathFinder
        import sys
        from core.llm.tests import conftest
        name = 'core.llm.client'
        assert name not in sys.modules
        actual_methods = []
        selected_loaders = []
        class MetadataLoader:
            def __init__(self, original):
                self.original = original
            def create_module(self, spec):
                assert spec.loader is self
                return self.original.create_module(spec)
            def exec_module(self, module):
                assert module.__loader__ is self
                assert module.__spec__.loader is self
                self.original.exec_module(module)
                actual_methods.append(module.LLMClient.flush_usage_to_scorecard)
            def __getattr__(self, attr):
                return getattr(self.original, attr)
        class ExistingFinder:
            def find_spec(self, fullname, path=None, target=None):
                if fullname != name:
                    return None
                spec = PathFinder.find_spec(fullname, path, target)
                assert spec is not None
                loader = MetadataLoader(spec.loader)
                spec.loader = loader
                selected_loaders.append(loader)
                return spec
        existing = ExistingFinder()
        sys.meta_path.insert(0, existing)
        outer = conftest._isolate_scorecard.__wrapped__()
        inner = conftest._isolate_scorecard.__wrapped__()
        outer_started = inner_started = False
        try:
            next(outer)
            outer_started = True
            assert name not in sys.modules, 'scorecard owner forced the client import'
            next(inner)
            inner_started = True
            assert name not in sys.modules, 'nested scorecard owner forced the client import'
            module = importlib.import_module(name)
            first = module.LLMClient
            first_inner = first.flush_usage_to_scorecard
            assert first_inner is not actual_methods[0]
            assert first.__new__(first).flush_usage_to_scorecard(emit_summary=False) is None
            assert module.__loader__ is module.__spec__.loader is selected_loaders[0]
            inner.close()
            inner_started = False
            assert first.flush_usage_to_scorecard is not first_inner
            assert first.flush_usage_to_scorecard is not actual_methods[0]
            assert first.__new__(first).flush_usage_to_scorecard() is None
            reloaded = importlib.reload(module)
            second = reloaded.LLMClient
            assert second is not first
            assert second.flush_usage_to_scorecard is not actual_methods[1]
            assert second.__new__(second).flush_usage_to_scorecard() is None
            assert first.__new__(first).flush_usage_to_scorecard() is None
            assert reloaded.__loader__ is reloaded.__spec__.loader is selected_loaders[1]
            outer.close()
            outer_started = False
            assert first.flush_usage_to_scorecard is actual_methods[0]
            assert second.flush_usage_to_scorecard is actual_methods[1]
            assert any(entry is existing for entry in sys.meta_path)
            assert not any(type(entry).__qualname__.startswith('_isolate_scorecard.<locals>.OwnerFinder')
                           for entry in sys.meta_path)
        finally:
            if inner_started:
                inner.close()
            if outer_started:
                outer.close()
            sys.meta_path[:] = [entry for entry in sys.meta_path if entry is not existing]
    ''')
    env = dict(os.environ)
    env['PYTHONPATH'] = os.pathsep.join([str(source), *sys.path])
    result = subprocess.run([sys.executable, '-B', '-c', script], cwd=source, env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, timeout=60, check=False)
    assert result.returncode == 0, result.stderr
