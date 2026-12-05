"""Private first-view controls for the SDK-loader code witness.

No provider calls or publication authority are needed to inspect this pin.
"""

from contextlib import contextmanager
import importlib
import importlib.util
import inspect
import sys

import pytest

from core.llm import client as sdk


@contextmanager
def _fresh_warm_view():
    # Resolve all dependencies before any caller mutates SDK bindings/code.
    # The fixture below primes these imports before entering this loader.
    name = "core.audit.ordinary_warm_cache"
    previous = sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, previous.__file__)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
        yield module
    finally:
        sys.modules[name] = previous


@pytest.fixture
def original_sdk():
    # Use the actual SDK-loader captures, even if a public alias was replaced.
    captured = inspect.getclosurevars(sdk._original_native_generation_delegate).nonlocals
    native = captured["native_class"]
    structured = captured["structured"]
    code = sdk._original_native_structured_generation_code()
    assert native.__dict__["generate_structured"] is structured
    assert structured.__code__ is code
    importlib.import_module("core.audit.ordinary_warm_cache")
    return native, structured, code


def test_first_warm_view_ignores_foreign_public_class(original_sdk, monkeypatch):
    native, structured, code = original_sdk

    class Foreign:
        def generate_structured(self):
            raise AssertionError("foreign producer must never run")

    with monkeypatch.context() as owned:
        owned.setattr(sdk, "LLMClient", Foreign)
        with _fresh_warm_view() as warm:
            # The old public-class lookup pins Foreign's code here.
            assert warm._SDK_CODE is code
            assert warm._SDK_CODE is structured.__code__
            assert warm._SDK_CODE is not Foreign.generate_structured.__code__
            assert sdk._original_native_structured_generation_code() is code


def test_in_place_code_change_before_first_view_cannot_rebaseline(original_sdk, monkeypatch):
    native, structured, code = original_sdk

    def replacement(self):
        raise AssertionError("changed producer must never run")

    with monkeypatch.context() as owned:
        owned.setattr(sdk, "LLMClient", native)
        owned.setattr(structured, "__code__", replacement.__code__)
        with _fresh_warm_view() as warm:
            assert warm._SDK_CODE is code
            assert warm._SDK_CODE is not structured.__code__
            assert sdk._original_native_structured_generation_code() is code
    assert structured.__code__ is code


def test_direct_wrapper_and_foreign_callers_remain_refused(original_sdk, monkeypatch):
    native, _, code = original_sdk

    class Foreign:
        pass

    class Subclass(native):
        pass

    def wrapper(warm, client):
        warm._actual_sdk_caller(client)

    with monkeypatch.context() as owned:
        owned.setattr(sdk, "LLMClient", native)
        with _fresh_warm_view() as warm:
            assert warm._SDK_CODE is code
            for client in (object.__new__(native), Foreign(), object.__new__(Subclass)):
                with pytest.raises(ValueError, match="warm cache hook not original SDK"):
                    warm._actual_sdk_caller(client)
                with pytest.raises(ValueError, match="warm cache hook not original SDK"):
                    wrapper(warm, client)
