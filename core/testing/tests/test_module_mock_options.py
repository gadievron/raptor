"""Check mock options on private modules and restore each original binding."""

import os
from types import ModuleType

import pytest

from core.testing.module_bindings import mock_module_attribute, patch_module_attribute


def _assert_namespace(owner, before):
    current = vars(owner)
    changed = [name for name, value in before.items() if name not in current or current[name] is not value]
    added = sorted(current.keys() - before.keys())
    assert changed == [] and added == [], (owner.__name__, changed, added)


@pytest.mark.parametrize("config", ["explicit", "return_value", "side_effect", "autospec", "spec_set"])
@pytest.mark.parametrize("binding", ["stored", "borrowed", "lazy"])
@pytest.mark.parametrize("exit_mode", ["normal", "error", "interrupt"])
def test_mock_context_preserves_configuration_and_borrowed_binding(config, binding, exit_mode):
    owner = ModuleType("owned_mock_consumer")
    module = ModuleType("borrowed_calls")
    token = object()
    def call(value):
        return value
    module.call = call
    if binding == "lazy":
        owner.__getattr__ = lambda name: module if name == "calls" else None
    elif binding == "borrowed":
        original = ModuleType("original_calls")
        vars(original).update(vars(module))
        module = original
        owner.calls = module
    else:
        owner.calls = module
    raw = dict(vars(owner))
    shared = dict(vars(module))
    kwargs = {"return_value": token} if config == "return_value" else {"side_effect": lambda value: token} if config == "side_effect" else {"autospec": True, "return_value": token} if config == "autospec" else {"spec_set": call, "return_value": token} if config == "spec_set" else {}
    args = [lambda value: token] if config == "explicit" else []
    caught = None
    try:
        with mock_module_attribute(owner, "calls", "call", *args, **kwargs) as mocked:
            assert owner.calls.call is mocked
            assert mocked(token) is token
            if config != "explicit":
                mocked.assert_called_once_with(token)
            _assert_namespace(module, shared)
            if exit_mode != "normal":
                raise RuntimeError("owned scope exit") if exit_mode == "error" else KeyboardInterrupt("owned scope exit")
    except BaseException as error:
        caught = error
    _assert_namespace(owner, raw)
    _assert_namespace(module, shared)
    if exit_mode == "normal":
        assert caught is None, repr(caught)
    else:
        assert isinstance(caught, RuntimeError if exit_mode == "error" else KeyboardInterrupt), repr(caught)


def test_mock_configuration_failure_restores_original_binding():
    owner = ModuleType("owned_mock_consumer")
    module = ModuleType("borrowed_calls")
    module.call = lambda value: value
    owner.calls = module
    raw = dict(vars(owner))
    with pytest.raises(TypeError):
        with mock_module_attribute(owner, "calls", "call", object(), autospec=True):
            pytest.fail("invalid patch configuration must refuse before entering")
    _assert_namespace(owner, raw)


@pytest.mark.parametrize("lazy", [False, True])
@pytest.mark.parametrize("exit_mode", ["normal", "error", "interrupt"])
def test_nested_contexts_restore_earlier_mock_and_original_binding(lazy, exit_mode):
    owner = ModuleType("owned_nested_consumer")
    module = ModuleType("borrowed_calls")
    module.first, module.second = lambda: None, lambda: None
    if lazy:
        owner.__getattr__ = lambda name: module if name == "calls" else None
    else:
        owner.calls = module
    raw, shared = dict(vars(owner)), dict(vars(module))
    with mock_module_attribute(owner, "calls", "first") as first:
        earlier = owner.calls
        caught = None
        try:
            with mock_module_attribute(owner, "calls", "second") as second:
                assert owner.calls.first is first and owner.calls.second is second
                _assert_namespace(module, shared)
                if exit_mode != "normal":
                    raise RuntimeError("nested exit") if exit_mode == "error" else KeyboardInterrupt("nested exit")
        except BaseException as error:
            caught = error
        assert owner.calls is earlier and owner.calls.first is first
        assert owner.calls.second is module.second
        assert caught is None if exit_mode == "normal" else isinstance(caught, RuntimeError if exit_mode == "error" else KeyboardInterrupt)
    _assert_namespace(owner, raw)
    _assert_namespace(module, shared)


@pytest.mark.parametrize("lazy", [False, True])
@pytest.mark.parametrize("exit_mode", ["normal", "error", "interrupt"])
def test_create_option_stays_on_private_binding(lazy, exit_mode):
    owner, module = ModuleType("owned_create_consumer"), ModuleType("borrowed_calls")
    if lazy:
        owner.__getattr__ = lambda name: module if name == "calls" else None
    else:
        owner.calls = module
    raw, shared = dict(vars(owner)), dict(vars(module))
    caught = None
    try:
        with mock_module_attribute(owner, "calls", "missing", create=True) as mocked:
            assert owner.calls.missing is mocked
            _assert_namespace(module, shared)
            if exit_mode != "normal":
                raise RuntimeError("owned create exit") if exit_mode == "error" else KeyboardInterrupt("owned create exit")
    except BaseException as error:
        caught = error
    _assert_namespace(owner, raw)
    _assert_namespace(module, shared)
    assert caught is None if exit_mode == "normal" else isinstance(caught, RuntimeError if exit_mode == "error" else KeyboardInterrupt)


def test_missing_attribute_refusal_restores_original_binding():
    owner, module = ModuleType("owned_missing_consumer"), ModuleType("borrowed_calls")
    owner.calls = module
    raw = dict(vars(owner))
    with pytest.raises(AttributeError):
        with mock_module_attribute(owner, "calls", "missing"):
            pytest.fail("missing attributes require explicit create=True")
    _assert_namespace(owner, raw)


def test_invalid_attribute_does_not_publish_consumer_view():
    consumer = ModuleType("owned_consumer")
    consumer.os = os
    with pytest.MonkeyPatch.context() as scope:
        with pytest.raises(AttributeError):
            patch_module_attribute(scope, consumer, "os", "_absent_test_attribute", object())
        assert consumer.os is os


def test_nonmodule_binding_is_rejected_without_mutation():
    consumer = ModuleType("owned_consumer")
    consumer.os = object()
    original = consumer.os
    with pytest.MonkeyPatch.context() as scope:
        with pytest.raises(TypeError, match="must be modules"):
            patch_module_attribute(scope, consumer, "os", "getpid", lambda: 41)
    assert consumer.os is original
